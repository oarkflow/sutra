package mongodb

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Aggregation pipeline subset and shared document helpers (sort,
// projection, expression evaluation).
//
// Supported stages: $match, $group (_id expression plus $sum/$avg/
// $min/$max/$count/$first/$last/$push/$addToSet accumulators), $sort,
// $project, $addFields/$set, $unset, $limit, $skip, $count, $unwind,
// $lookup (equality and let+pipeline), $facet.
// Expressions: "$path" references, literals, nested documents/arrays
// of expressions, and $add/$subtract/$multiply/$divide/$concat/
// $toString/$literal operators. Anything else is an error, never a
// silent no-op.

// evalExpr evaluates an aggregation expression against a document.
func evalExpr(doc Doc, expr any) (any, error) {
	return evalExprVars(doc, expr, nil)
}

// evalExprVars is evalExpr with $$variable bindings (from $lookup
// let). $$ROOT is always available.
func evalExprVars(doc Doc, expr any, vars map[string]any) (any, error) {
	switch t := expr.(type) {
	case string:
		if strings.HasPrefix(t, "$$ROOT") {
			rest := strings.TrimPrefix(t, "$$ROOT")
			if rest == "" {
				return cloneDoc(doc), nil
			}
			if strings.HasPrefix(rest, ".") {
				return cloneValue(getPath(doc, rest[1:])), nil
			}
			return nil, fmt.Errorf("unsupported variable %q", t)
		}
		if strings.HasPrefix(t, "$$") {
			name := t[2:]
			field := ""
			if i := strings.Index(name, "."); i >= 0 {
				field = name[i+1:]
				name = name[:i]
			}
			v, ok := vars[name]
			if !ok {
				return nil, fmt.Errorf("undefined variable $$%s", name)
			}
			if field != "" {
				if vd, ok := asDoc(v); ok {
					return cloneValue(getPath(vd, field)), nil
				}
				return nil, nil
			}
			return cloneValue(v), nil
		}
		if strings.HasPrefix(t, "$") {
			return cloneValue(getPath(doc, t[1:])), nil
		}
		return t, nil
	case Doc:
		if len(t) == 1 && strings.HasPrefix(t[0].Key, "$") {
			return evalOperatorVars(doc, t[0].Key, t[0].Value, vars)
		}
		out := make(Doc, 0, len(t))
		for _, f := range t {
			v, err := evalExprVars(doc, f.Value, vars)
			if err != nil {
				return nil, err
			}
			out = append(out, Field{f.Key, v})
		}
		return out, nil
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			v, err := evalExprVars(doc, e, vars)
			if err != nil {
				return nil, err
			}
			out[i] = v
		}
		return out, nil
	default:
		return expr, nil
	}
}

func evalOperator(doc Doc, op string, arg any) (any, error) {
	return evalOperatorVars(doc, op, arg, nil)
}

func evalOperatorVars(doc Doc, op string, arg any, vars map[string]any) (any, error) {
	switch op {
	case "$literal":
		return cloneValue(arg), nil
	case "$add", "$subtract", "$multiply", "$divide":
		args, ok := arg.([]any)
		if !ok || len(args) == 0 {
			return nil, fmt.Errorf("%s requires an array of expressions", op)
		}
		var result float64
		allInt := true
		for i, a := range args {
			v, err := evalExprVars(doc, a, vars)
			if err != nil {
				return nil, err
			}
			f, ok := toFloat(v)
			if !ok {
				return nil, fmt.Errorf("%s operand is not numeric: %v", op, v)
			}
			if _, isFloat := v.(float64); isFloat {
				allInt = false
			}
			switch {
			case i == 0:
				result = f
			case op == "$add":
				result += f
			case op == "$subtract":
				result -= f
			case op == "$multiply":
				result *= f
			case op == "$divide":
				if f == 0 {
					return nil, fmt.Errorf("$divide by zero")
				}
				result /= f
				allInt = false
			}
		}
		if allInt {
			return int64(result), nil
		}
		return result, nil
	case "$concat":
		args, ok := arg.([]any)
		if !ok {
			return nil, fmt.Errorf("$concat requires an array")
		}
		var sb strings.Builder
		for _, a := range args {
			v, err := evalExprVars(doc, a, vars)
			if err != nil {
				return nil, err
			}
			s, ok := v.(string)
			if !ok {
				return nil, fmt.Errorf("$concat operand is not a string: %v", v)
			}
			sb.WriteString(s)
		}
		return sb.String(), nil
	case "$toString":
		v, err := evalExprVars(doc, arg, vars)
		if err != nil {
			return nil, err
		}
		switch t := v.(type) {
		case string:
			return t, nil
		case Decimal128:
			return t.String(), nil
		case ObjectID:
			return fmt.Sprintf("%x", t[:]), nil
		case bool:
			return strconv.FormatBool(t), nil
		default:
			if f, ok := toFloat(v); ok {
				if _, isFloat := v.(float64); isFloat {
					return strconv.FormatFloat(f, 'g', -1, 64), nil
				}
				return strconv.FormatInt(int64(f), 10), nil
			}
			return nil, fmt.Errorf("$toString unsupported value %v", v)
		}
	case "$eq", "$ne", "$gt", "$gte", "$lt", "$lte":
		args, ok := arg.([]any)
		if !ok || len(args) != 2 {
			return nil, fmt.Errorf("%s requires two operands", op)
		}
		lhs, err := evalExprVars(doc, args[0], vars)
		if err != nil {
			return nil, err
		}
		rhs, err := evalExprVars(doc, args[1], vars)
		if err != nil {
			return nil, err
		}
		cmp := compareBSON(lhs, rhs)
		switch op {
		case "$eq":
			return cmp == 0, nil
		case "$ne":
			return cmp != 0, nil
		case "$gt":
			return cmp > 0, nil
		case "$gte":
			return cmp >= 0, nil
		case "$lt":
			return cmp < 0, nil
		default:
			return cmp <= 0, nil
		}
	case "$and", "$or":
		args, ok := arg.([]any)
		if !ok {
			return nil, fmt.Errorf("%s requires an array", op)
		}
		for _, e := range args {
			v, err := evalExprVars(doc, e, vars)
			if err != nil {
				return nil, err
			}
			truthy := v != nil && v != false
			if op == "$and" && !truthy {
				return false, nil
			}
			if op == "$or" && truthy {
				return true, nil
			}
		}
		return op == "$and", nil
	case "$not":
		args, ok := arg.([]any)
		if !ok || len(args) != 1 {
			return nil, fmt.Errorf("$not requires one operand")
		}
		v, err := evalExprVars(doc, args[0], vars)
		if err != nil {
			return nil, err
		}
		return v == nil || v == false, nil
	default:
		return nil, fmt.Errorf("unsupported expression operator %s", op)
	}
}

// compareBSON orders values by BSON type order (subset): null <
// numbers (incl. decimal128, NaN first) < string < document < array <
// binary < ObjectId < bool < date < timestamp < regex.
func compareBSON(a, b any) int {
	ra, rb := bsonRank(a), bsonRank(b)
	if ra != rb {
		if ra < rb {
			return -1
		}
		return 1
	}
	switch at := a.(type) {
	case nil:
		return 0
	case string:
		return strings.Compare(at, b.(string))
	case bool:
		bt := b.(bool)
		if at == bt {
			return 0
		}
		if !at {
			return -1
		}
		return 1
	case time.Time:
		bt := b.(time.Time)
		if at.Before(bt) {
			return -1
		}
		if at.After(bt) {
			return 1
		}
		return 0
	case ObjectID:
		bt := b.(ObjectID)
		for i := range at {
			if at[i] != bt[i] {
				if at[i] < bt[i] {
					return -1
				}
				return 1
			}
		}
		return 0
	case []byte:
		bt, _ := b.([]byte)
		return compareBytes(at, bt)
	case Doc:
		bt, _ := asDoc(b)
		return compareDocs(at, bt)
	case []any:
		bt, _ := b.([]any)
		for i := 0; i < len(at) && i < len(bt); i++ {
			if c := compareBSON(at[i], bt[i]); c != 0 {
				return c
			}
		}
		return compareInts(len(at), len(bt))
	case Regex:
		bt, _ := b.(Regex)
		if c := strings.Compare(at.Pattern, bt.Pattern); c != 0 {
			return c
		}
		return strings.Compare(at.Options, bt.Options)
	default:
		// Numbers.
		if ad, ok := a.(Decimal128); ok {
			if bd, ok := b.(Decimal128); ok {
				return compareDecimal128(ad, bd)
			}
		}
		af, aok := toFloat(a)
		bf, bok := toFloat(b)
		if aok && bok {
			// NaN sorts below all other numbers in BSON.
			aNaN, bNaN := af != af, bf != bf
			if aNaN && bNaN {
				return 0
			}
			if aNaN {
				return -1
			}
			if bNaN {
				return 1
			}
			if af < bf {
				return -1
			}
			if af > bf {
				return 1
			}
			return 0
		}
		return 0
	}
}

func compareBytes(a, b []byte) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return compareInts(len(a), len(b))
}

func compareInts(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func compareDocs(a, b Doc) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if c := strings.Compare(a[i].Key, b[i].Key); c != 0 {
			return c
		}
		if c := compareBSON(a[i].Value, b[i].Value); c != 0 {
			return c
		}
	}
	return compareInts(len(a), len(b))
}

func bsonRank(v any) int {
	switch v.(type) {
	case nil:
		return 0
	case int, int32, int64, float64, Decimal128:
		return 1
	case string:
		return 2
	case Doc, map[string]any:
		return 3
	case []any:
		return 4
	case []byte:
		return 5
	case ObjectID:
		return 6
	case bool:
		return 7
	case time.Time:
		return 8
	case Timestamp:
		return 9
	case Regex:
		return 10
	}
	return 11
}

// sortDocs sorts in place by a sort specification document
// {field: 1|-1, ...} (stable, keys applied in order).
func sortDocs(docs []Doc, spec Doc) {
	sort.SliceStable(docs, func(i, j int) bool {
		for _, f := range spec {
			dir := 1
			if n, ok := toFloat(f.Value); ok && n < 0 {
				dir = -1
			}
			c := compareBSON(getPath(docs[i], f.Key), getPath(docs[j], f.Key))
			if c != 0 {
				return c*dir < 0
			}
		}
		return false
	})
}

// projectDoc applies a projection document: inclusion ({a: 1,
// renamed: "$path", computed: {...}}) or exclusion ({a: 0}); _id is
// included by default in inclusion mode unless _id: 0. Mixing
// inclusion and exclusion (other than _id) is an error.
func projectDoc(doc, proj Doc) (Doc, error) {
	if len(proj) == 0 {
		return cloneDoc(doc), nil
	}
	inclusion := false
	exclusion := false
	for _, f := range proj {
		if isTruthyFlag(f.Value) {
			inclusion = true
		} else if isFalsyFlag(f.Value) {
			if f.Key != "_id" {
				exclusion = true
			}
		} else {
			inclusion = true // expression
		}
	}
	if inclusion && exclusion {
		return nil, fmt.Errorf("cannot mix inclusion and exclusion in projection")
	}
	if exclusion || !inclusion {
		out := cloneDoc(doc)
		for _, f := range proj {
			if isFalsyFlag(f.Value) {
				out = unsetPath(out, f.Key)
			}
		}
		return out, nil
	}
	out := Doc{}
	idExcluded := false
	for _, f := range proj {
		if f.Key == "_id" && isFalsyFlag(f.Value) {
			idExcluded = true
		}
	}
	if !idExcluded && doc.Get("_id") != nil {
		// _id first, unless the projection redefines it below.
		redefined := false
		for _, f := range proj {
			if f.Key == "_id" && !isTruthyFlag(f.Value) {
				redefined = true
			}
		}
		if !redefined {
			out = append(out, Field{"_id", cloneValue(doc.Get("_id"))})
		}
	}
	for _, f := range proj {
		if f.Key == "_id" && isFalsyFlag(f.Value) {
			continue
		}
		if isTruthyFlag(f.Value) {
			if f.Key == "_id" {
				continue // already added
			}
			if hasPath(doc, f.Key) {
				out = setPath(out, f.Key, cloneValue(getPath(doc, f.Key)))
			}
			continue
		}
		v, err := evalExpr(doc, f.Value)
		if err != nil {
			return nil, err
		}
		out = setPath(out, f.Key, v)
	}
	return out, nil
}

func isTruthyFlag(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case int32, int64, int, float64:
		f, _ := toFloat(v)
		return f != 0
	}
	return false
}

func isFalsyFlag(v any) bool {
	switch t := v.(type) {
	case bool:
		return !t
	case int32, int64, int, float64:
		f, _ := toFloat(v)
		return f == 0
	}
	return false
}

// runPipeline executes aggregation stages over docs (already clones).
func runPipeline(docs []Doc, pipeline []any) ([]Doc, error) {
	return runPipelineEnv(docs, pipeline, nil)
}

func runPipelineEnv(docs []Doc, pipeline []any, env *pipelineEnv) ([]Doc, error) {
	var err error
	for _, stageVal := range pipeline {
		stage, ok := asDoc(stageVal)
		if !ok || len(stage) != 1 {
			return nil, fmt.Errorf("each pipeline stage must be a single-key document")
		}
		name, arg := stage[0].Key, stage[0].Value
		switch name {
		case "$match":
			filter, ok := asDoc(arg)
			if !ok {
				return nil, fmt.Errorf("$match requires a document")
			}
			var out []Doc
			for _, d := range docs {
				var vars map[string]any
				if env != nil {
					vars = env.vars
				}
				if matchFilterVars(d, filter, vars) {
					out = append(out, d)
				}
			}
			docs = out
		case "$sort":
			spec, ok := asDoc(arg)
			if !ok {
				return nil, fmt.Errorf("$sort requires a document")
			}
			sortDocs(docs, spec)
		case "$limit":
			n := intValue(arg)
			if n <= 0 {
				return nil, fmt.Errorf("$limit must be positive")
			}
			if n < len(docs) {
				docs = docs[:n]
			}
		case "$skip":
			n := intValue(arg)
			if n < 0 {
				return nil, fmt.Errorf("$skip must not be negative")
			}
			if n >= len(docs) {
				docs = nil
			} else {
				docs = docs[n:]
			}
		case "$project":
			proj, ok := asDoc(arg)
			if !ok {
				return nil, fmt.Errorf("$project requires a document")
			}
			for i, d := range docs {
				docs[i], err = projectDoc(d, proj)
				if err != nil {
					return nil, err
				}
			}
		case "$addFields", "$set":
			fields, ok := asDoc(arg)
			if !ok {
				return nil, fmt.Errorf("%s requires a document", name)
			}
			for i, d := range docs {
				for _, f := range fields {
					v, err := evalExpr(d, f.Value)
					if err != nil {
						return nil, err
					}
					d = setPath(d, f.Key, v)
				}
				docs[i] = d
			}
		case "$unset":
			var names []string
			switch t := arg.(type) {
			case string:
				names = []string{t}
			case []any:
				for _, e := range t {
					if s, ok := e.(string); ok {
						names = append(names, s)
					}
				}
			default:
				return nil, fmt.Errorf("$unset requires a string or array of strings")
			}
			for i, d := range docs {
				for _, n := range names {
					d = unsetPath(d, n)
				}
				docs[i] = d
			}
		case "$count":
			field, ok := arg.(string)
			if !ok || field == "" || strings.HasPrefix(field, "$") || strings.Contains(field, ".") {
				return nil, fmt.Errorf("$count requires a field name string")
			}
			if len(docs) == 0 {
				docs = nil // $count emits nothing for empty input
			} else {
				docs = []Doc{{{field, int32(len(docs))}}}
			}
		case "$unwind":
			docs, err = unwindStage(docs, arg)
			if err != nil {
				return nil, err
			}
		case "$lookup":
			docs, err = lookupStage(docs, arg, env)
			if err != nil {
				return nil, err
			}
		case "$facet":
			docs, err = facetStage(docs, arg, env)
			if err != nil {
				return nil, err
			}
		case "$group":
			spec, ok := asDoc(arg)
			if !ok {
				return nil, fmt.Errorf("$group requires a document")
			}
			docs, err = groupStage(docs, spec)
			if err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("unsupported aggregation stage %s", name)
		}
	}
	if docs == nil {
		docs = []Doc{}
	}
	return docs, nil
}

func unwindStage(docs []Doc, arg any) ([]Doc, error) {
	var path string
	preserve := false
	indexField := ""
	switch t := arg.(type) {
	case string:
		path = t
	case Doc:
		path, _ = t.Get("path").(string)
		preserve, _ = t.Get("preserveNullAndEmptyArrays").(bool)
		indexField, _ = t.Get("includeArrayIndex").(string)
	default:
		if d, ok := asDoc(arg); ok {
			return unwindStage(docs, d)
		}
		return nil, fmt.Errorf("$unwind requires a string or document")
	}
	if !strings.HasPrefix(path, "$") {
		return nil, fmt.Errorf("$unwind path must start with $")
	}
	field := path[1:]
	var out []Doc
	for _, d := range docs {
		v := getPath(d, field)
		arr, isArr := v.([]any)
		switch {
		case isArr && len(arr) > 0:
			for i, e := range arr {
				nd := setPath(cloneDoc(d), field, cloneValue(e))
				if indexField != "" {
					nd = setPath(nd, indexField, int64(i))
				}
				out = append(out, nd)
			}
		case isArr && len(arr) == 0:
			if preserve {
				nd := unsetPath(cloneDoc(d), field)
				if indexField != "" {
					nd = setPath(nd, indexField, nil)
				}
				out = append(out, nd)
			}
		case v == nil:
			if preserve {
				nd := cloneDoc(d)
				if indexField != "" {
					nd = setPath(nd, indexField, nil)
				}
				out = append(out, nd)
			}
		default:
			// Non-array, non-null: treated as a single-element array.
			nd := cloneDoc(d)
			if indexField != "" {
				nd = setPath(nd, indexField, nil)
			}
			out = append(out, nd)
		}
	}
	return out, nil
}

type accumulator struct {
	op    string
	expr  any
	sum   float64
	count int
	anyF  bool // saw a float64 (result type promotion)
	any64 bool
	best  any
	has   bool
	list  []any
}

func (a *accumulator) add(doc Doc) error {
	if a.op == "$count" {
		a.count++
		return nil
	}
	v, err := evalExpr(doc, a.expr)
	if err != nil {
		return err
	}
	switch a.op {
	case "$sum", "$avg":
		if f, ok := toFloat(v); ok {
			a.sum += f
			a.count++
			if _, isFloat := v.(float64); isFloat {
				a.anyF = true
			}
			if _, is64 := v.(int64); is64 {
				a.any64 = true
			}
		}
		// Non-numeric values are ignored by $sum/$avg (MongoDB rule).
	case "$min":
		if !a.has || compareBSON(v, a.best) < 0 {
			a.best, a.has = cloneValue(v), true
		}
	case "$max":
		if !a.has || compareBSON(v, a.best) > 0 {
			a.best, a.has = cloneValue(v), true
		}
	case "$first":
		if !a.has {
			a.best, a.has = cloneValue(v), true
		}
	case "$last":
		a.best, a.has = cloneValue(v), true
	case "$push":
		a.list = append(a.list, cloneValue(v))
	case "$addToSet":
		for _, e := range a.list {
			if valuesEqual(e, v) {
				return nil
			}
		}
		a.list = append(a.list, cloneValue(v))
	default:
		return fmt.Errorf("unsupported accumulator %s", a.op)
	}
	return nil
}

func (a *accumulator) result() any {
	switch a.op {
	case "$count":
		return int32(a.count)
	case "$sum":
		if a.anyF {
			return a.sum
		}
		if a.any64 {
			return int64(a.sum)
		}
		return int32(a.sum)
	case "$avg":
		if a.count == 0 {
			return nil
		}
		return a.sum / float64(a.count)
	case "$push", "$addToSet":
		if a.list == nil {
			return []any{}
		}
		return a.list
	default: // $min/$max/$first/$last
		return a.best
	}
}

// groupKey renders a group _id value as a canonical map key.
func groupKey(v any) string {
	var sb strings.Builder
	writeGroupKey(&sb, v)
	return sb.String()
}

func writeGroupKey(sb *strings.Builder, v any) {
	switch t := v.(type) {
	case nil:
		sb.WriteString("null;")
	case string:
		fmt.Fprintf(sb, "s%q;", t)
	case bool:
		fmt.Fprintf(sb, "b%v;", t)
	case Decimal128:
		fmt.Fprintf(sb, "dec%s;", t.String())
	case ObjectID:
		fmt.Fprintf(sb, "oid%x;", t[:])
	case Doc:
		sb.WriteString("{")
		for _, f := range t {
			fmt.Fprintf(sb, "%q:", f.Key)
			writeGroupKey(sb, f.Value)
		}
		sb.WriteString("};")
	case []any:
		sb.WriteString("[")
		for _, e := range t {
			writeGroupKey(sb, e)
		}
		sb.WriteString("];")
	case time.Time:
		fmt.Fprintf(sb, "date%d;", t.UnixMilli())
	default:
		if f, ok := toFloat(v); ok {
			fmt.Fprintf(sb, "n%v;", f)
			return
		}
		fmt.Fprintf(sb, "%#v;", v)
	}
}

func groupStage(docs []Doc, spec Doc) ([]Doc, error) {
	idExpr, hasID := any(nil), false
	type fieldSpec struct {
		name string
		op   string
		expr any
	}
	var fields []fieldSpec
	for _, f := range spec {
		if f.Key == "_id" {
			idExpr, hasID = f.Value, true
			continue
		}
		accDoc, ok := asDoc(f.Value)
		if !ok || len(accDoc) != 1 {
			return nil, fmt.Errorf("$group field %q must be an accumulator document", f.Key)
		}
		op := accDoc[0].Key
		switch op {
		case "$sum", "$avg", "$min", "$max", "$count", "$first", "$last", "$push", "$addToSet":
		default:
			return nil, fmt.Errorf("unsupported accumulator %s", op)
		}
		fields = append(fields, fieldSpec{f.Key, op, accDoc[0].Value})
	}
	if !hasID {
		return nil, fmt.Errorf("$group requires an _id expression")
	}
	type group struct {
		id   any
		accs []*accumulator
	}
	groups := map[string]*group{}
	var order []*group // first-seen order (MongoDB does not guarantee order)
	for _, d := range docs {
		idVal, err := evalExpr(d, idExpr)
		if err != nil {
			return nil, err
		}
		key := groupKey(idVal)
		g, ok := groups[key]
		if !ok {
			g = &group{id: cloneValue(idVal)}
			for _, fs := range fields {
				g.accs = append(g.accs, &accumulator{op: fs.op, expr: fs.expr})
			}
			groups[key] = g
			order = append(order, g)
		}
		for _, acc := range g.accs {
			if err := acc.add(d); err != nil {
				return nil, err
			}
		}
	}
	out := make([]Doc, 0, len(order))
	for _, g := range order {
		doc := Doc{{"_id", g.id}}
		for i, fs := range fields {
			doc = append(doc, Field{fs.name, g.accs[i].result()})
		}
		out = append(out, doc)
	}
	return out, nil
}

// matchRegexValue tests a field value against a BSON regex (string
// values, or any element of an array field).
func matchRegexValue(val any, re Regex) bool {
	pattern := re.Pattern
	flags := ""
	for _, opt := range re.Options {
		switch opt {
		case 'i', 'm', 's', 'x':
			flags += string(opt)
		case 'l', 'u', 'w':
			// Locale/unicode flags: accepted, no-op for Go regexp
			// (which is Unicode-aware by default).
		default:
			return false
		}
	}
	if flags != "" {
		pattern = "(?" + flags + ")" + pattern
	}
	compiled, err := regexp.Compile(pattern)
	if err != nil {
		return false
	}
	switch t := val.(type) {
	case string:
		return compiled.MatchString(t)
	case []any:
		for _, e := range t {
			if s, ok := e.(string); ok && compiled.MatchString(s) {
				return true
			}
		}
	}
	return false
}
