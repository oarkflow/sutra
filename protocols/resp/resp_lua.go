package resp

// Lua-subset evaluator for EVAL/FCALL. See resp_script.go header for the
// supported subset. Values: nil, bool, float64, string, *luaTable,
// *luaFunc; luaMulti is a transient multiple-return bundle.

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/rand"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type luaMulti []any

type luaError struct{ msg string }

func (e *luaError) Error() string { return e.msg }

var errBreak = fmt.Errorf("break")

func luaErr(format string, args ...any) error {
	return &luaError{msg: fmt.Sprintf(format, args...)}
}

func unwrap(v any) any {
	if m, ok := v.(luaMulti); ok {
		if len(m) == 0 {
			return nil
		}
		return m[0]
	}
	return v
}

// ---- tables ----

type luaTable struct {
	arr  []any
	hash map[string]any // encoded keys: s:<str>, n:<num>, b:<bool>
	meta *luaTable
}

func newLuaTable() *luaTable { return &luaTable{hash: map[string]any{}} }

func luaTableOf(xs []string) *luaTable {
	t := newLuaTable()
	for _, x := range xs {
		t.arr = append(t.arr, x)
	}
	return t
}

func encodeKey(k any) (string, bool) {
	switch t := k.(type) {
	case string:
		return "s:" + t, true
	case float64:
		return "n:" + strconv.FormatFloat(t, 'g', -1, 64), true
	case bool:
		return "b:" + strconv.FormatBool(t), true
	}
	return "", false
}

func decodeKey(enc string) any {
	switch {
	case strings.HasPrefix(enc, "s:"):
		return enc[2:]
	case strings.HasPrefix(enc, "n:"):
		f, _ := strconv.ParseFloat(enc[2:], 64)
		return f
	case strings.HasPrefix(enc, "b:"):
		return enc[2:] == "true"
	}
	return enc
}

func (t *luaTable) rawGet(k any) any {
	k = unwrap(k)
	if n, ok := k.(float64); ok && n == math.Trunc(n) && n >= 1 {
		if int(n) <= len(t.arr) {
			return t.arr[int(n)-1]
		}
		return nil
	}
	if enc, ok := encodeKey(k); ok {
		return t.hash[enc]
	}
	return nil
}

func (t *luaTable) rawSet(k, v any) {
	k, v = unwrap(k), unwrap(v)
	if n, ok := k.(float64); ok && n == math.Trunc(n) && n >= 1 {
		i := int(n) - 1
		for len(t.arr) <= i {
			t.arr = append(t.arr, nil)
		}
		t.arr[i] = v
		return
	}
	if enc, ok := encodeKey(k); ok {
		if v == nil {
			delete(t.hash, enc)
		} else {
			t.hash[enc] = v
		}
	}
}

func (t *luaTable) getField(name string) any { return t.hash["s:"+name] }
func (t *luaTable) setField(name string, v any) {
	if v == nil {
		delete(t.hash, "s:"+name)
	} else {
		t.hash["s:"+name] = v
	}
}

func (t *luaTable) length() int {
	n := 0
	for n < len(t.arr) && t.arr[n] != nil {
		n++
	}
	return n
}

func (t *luaTable) metamethod(name string) any {
	if t.meta == nil {
		return nil
	}
	return t.meta.getField(name)
}

// index implements t[k] with __index (table or function).
func (t *luaTable) index(env *scriptEnv, k any) (any, error) {
	cur := t
	for depth := 0; depth < 100; depth++ {
		if v := cur.rawGet(k); v != nil {
			return v, nil
		}
		mm := cur.metamethod("__index")
		if mm == nil {
			return nil, nil
		}
		switch m := mm.(type) {
		case *luaTable:
			cur = m
		case *luaFunc:
			return m.call(env, []any{t, k})
		default:
			return nil, luaErr("attempt to index with non-table __index")
		}
	}
	return nil, luaErr("__index chain too long")
}

// newIndex implements t[k]=v with __newindex.
func (t *luaTable) newIndex(env *scriptEnv, k, v any) error {
	cur := t
	for depth := 0; depth < 100; depth++ {
		if cur.rawGet(k) != nil || cur.metamethod("__newindex") == nil {
			cur.rawSet(k, v)
			return nil
		}
		switch m := cur.metamethod("__newindex").(type) {
		case *luaTable:
			cur = m
		case *luaFunc:
			_, err := m.call(env, []any{t, k, v})
			return err
		default:
			return luaErr("attempt to index with non-table __newindex")
		}
	}
	return luaErr("__newindex chain too long")
}

// ---- scopes, functions, env ----

type luaScope struct {
	vars    map[string]any
	parent  *luaScope
	varargs []any
}

func (sc *luaScope) lookup(name string) (any, bool) {
	for s := sc; s != nil; s = s.parent {
		if v, ok := s.vars[name]; ok {
			return v, true
		}
	}
	return nil, false
}

func (sc *luaScope) assign(name string, v any) {
	for s := sc; s != nil; s = s.parent {
		if _, ok := s.vars[name]; ok {
			s.vars[name] = v
			return
		}
		if s.parent == nil {
			s.vars[name] = v
			return
		}
	}
}

func (sc *luaScope) findVarargs() []any {
	for s := sc; s != nil; s = s.parent {
		if s.varargs != nil {
			return s.varargs
		}
	}
	return nil
}

type luaFunc struct {
	params  []string
	vararg  bool
	body    []stmt
	scope   *luaScope // captured scope (closure)
	builtin func(env *scriptEnv, args []any) (any, error)
	name    string
}

func (f *luaFunc) call(env *scriptEnv, args []any) (any, error) {
	if env != nil {
		*env.steps++
		if *env.steps > 1000000 {
			return nil, luaErr("script step limit exceeded")
		}
		if *env.depth > 200 {
			return nil, luaErr("script call depth limit exceeded")
		}
		*env.depth++
		defer func() { *env.depth-- }()
	}
	if f.builtin != nil {
		return f.builtin(env, args)
	}
	sc := &luaScope{vars: map[string]any{}, parent: f.scope}
	for i, p := range f.params {
		if i < len(args) {
			sc.vars[p] = args[i]
		} else {
			sc.vars[p] = nil
		}
	}
	if f.vararg {
		if len(args) > len(f.params) {
			sc.varargs = append([]any(nil), args[len(f.params):]...)
		} else {
			sc.varargs = []any{}
		}
	}
	callEnv := &scriptEnv{s: env.s, cn: env.cn, scope: sc, steps: env.steps, depth: env.depth}
	v, _, err := callEnv.execBlock(f.body)
	if err == errBreak {
		err = luaErr("break outside loop")
	}
	return v, err
}

type scriptEnv struct {
	s     *server
	cn    *conn
	scope *luaScope
	steps *int
	depth *int
}

func (env *scriptEnv) child() *scriptEnv {
	return &scriptEnv{s: env.s, cn: env.cn,
		scope: &luaScope{vars: map[string]any{}, parent: env.scope},
		steps: env.steps, depth: env.depth}
}

func (env *scriptEnv) execBlock(stmts []stmt) (any, bool, error) {
	for _, st := range stmts {
		*env.steps++
		if *env.steps > 1000000 {
			return nil, false, luaErr("script step limit exceeded")
		}
		v, ret, err := st(env)
		if ret || err != nil {
			return v, ret, err
		}
	}
	return nil, false, nil
}

// execScoped runs a block in a fresh child scope (if/while/for/do).
func (env *scriptEnv) execScoped(stmts []stmt) (any, bool, error) {
	return env.child().execBlock(stmts)
}

func (env *scriptEnv) step() error {
	*env.steps++
	if *env.steps > 1000000 {
		return luaErr("script step limit exceeded")
	}
	return nil
}

// callValue calls a function value or a table with __call.
func callValue(env *scriptEnv, fn any, args []any) (any, error) {
	switch f := unwrap(fn).(type) {
	case *luaFunc:
		return f.call(env, args)
	case *luaTable:
		if mm := f.metamethod("__call"); mm != nil {
			return callValue(env, mm, append([]any{f}, args...))
		}
	}
	return nil, luaErr("attempt to call a %s value", luaType(fn))
}

func luaType(v any) string {
	switch unwrap(v).(type) {
	case nil:
		return "nil"
	case bool:
		return "boolean"
	case float64:
		return "number"
	case string:
		return "string"
	case *luaTable:
		return "table"
	case *luaFunc:
		return "function"
	}
	return "userdata"
}

func scriptTruthy(v any) bool {
	v = unwrap(v)
	if v == nil {
		return false
	}
	if b, ok := v.(bool); ok {
		return b
	}
	return true
}

func scriptNumber(v any) (float64, bool) {
	switch t := unwrap(v).(type) {
	case float64:
		return t, true
	case int64:
		return float64(t), true
	case int:
		return float64(t), true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(t), 64)
		return f, err == nil
	}
	return 0, false
}

func scriptToString(v any) string {
	return scriptToStringEnv(nil, v)
}

func scriptToStringEnv(env *scriptEnv, v any) string {
	switch t := unwrap(v).(type) {
	case nil:
		return "nil"
	case bool:
		return strconv.FormatBool(t)
	case string:
		return t
	case float64:
		if t == math.Trunc(t) && !math.IsInf(t, 0) && math.Abs(t) < 1e15 {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'g', 14, 64)
	case *luaTable:
		if env != nil {
			if mm := t.metamethod("__tostring"); mm != nil {
				if r, err := callValue(env, mm, []any{t}); err == nil {
					if s, ok := unwrap(r).(string); ok {
						return s
					}
				}
			}
		}
		return fmt.Sprintf("table: %p", t)
	case *luaFunc:
		return fmt.Sprintf("function: %p", t)
	default:
		return fmt.Sprintf("%v", t)
	}
}

// ---- entry points ----

func parseScript(body string) ([]stmt, error) {
	toks, err := lexScript(body)
	if err != nil {
		return nil, err
	}
	p := &scriptParser{toks: toks}
	stmts, err := p.parseBlock()
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.toks) {
		return nil, fmt.Errorf("unexpected token '%s'", p.toks[p.pos].text)
	}
	return stmts, nil
}

func (s *server) runScript(cn *conn, w io.Writer, body string, keys, argv []string, ro bool, params []string) {
	if cn.inScript >= 4 {
		errReply(w, "script nesting too deep")
		return
	}
	stmts, err := parseScript(body)
	if err != nil {
		errReply(w, "Error compiling script: "+err.Error())
		return
	}
	steps, depth := 0, 0
	scope := luaGlobals()
	scope.vars["KEYS"] = luaTableOf(keys)
	scope.vars["ARGV"] = luaTableOf(argv)
	if len(params) > 0 {
		child := &luaScope{vars: map[string]any{}, parent: scope}
		child.vars[params[0]] = luaTableOf(keys)
		if len(params) > 1 {
			child.vars[params[1]] = luaTableOf(argv)
		}
		scope = child
	}
	env := &scriptEnv{s: s, cn: cn, scope: scope, steps: &steps, depth: &depth}
	prevRO := cn.scriptRO
	if ro {
		cn.scriptRO = true
	}
	cn.inScript++
	v, _, err := env.execBlock(stmts)
	cn.inScript--
	cn.scriptRO = prevRO
	if err == errBreak {
		err = luaErr("break outside loop")
	}
	if err != nil {
		errReply(w, "Error running script: "+err.Error())
		return
	}
	writeScriptValue(w, unwrap(v))
}

func (s *server) callLuaFunction(cn *conn, w io.Writer, fn *luaFunc, keys, argv []string, ro bool) {
	if cn.inScript >= 4 {
		errReply(w, "script nesting too deep")
		return
	}
	steps, depth := 0, 0
	env := &scriptEnv{s: s, cn: cn, scope: luaGlobals(), steps: &steps, depth: &depth}
	prevRO := cn.scriptRO
	if ro {
		cn.scriptRO = true
	}
	cn.inScript++
	v, err := fn.call(env, []any{luaTableOf(keys), luaTableOf(argv)})
	cn.inScript--
	cn.scriptRO = prevRO
	if err != nil {
		errReply(w, "Error running script: "+err.Error())
		return
	}
	writeScriptValue(w, unwrap(v))
}

// compileFunctionLibrary runs the library chunk with a capturing
// redis.register_function, returning closures by name.
func compileFunctionLibrary(code string) (map[string]*luaFunc, error) {
	stmts, err := parseScript(code)
	if err != nil {
		return nil, err
	}
	captured := map[string]*luaFunc{}
	scope := luaGlobals()
	if redis, ok := scope.vars["redis"].(*luaTable); ok {
		redis.setField("register_function", &luaFunc{name: "register_function",
			builtin: func(env *scriptEnv, args []any) (any, error) {
				if len(args) == 1 {
					if t, ok := unwrap(args[0]).(*luaTable); ok {
						name, _ := t.getField("function_name").(string)
						fn, _ := t.getField("callback").(*luaFunc)
						if name != "" && fn != nil {
							captured[name] = fn
							return nil, nil
						}
					}
					return nil, luaErr("malformed register_function")
				}
				if len(args) >= 2 {
					name, _ := unwrap(args[0]).(string)
					fn, _ := unwrap(args[1]).(*luaFunc)
					if name != "" && fn != nil {
						captured[name] = fn
						return nil, nil
					}
				}
				return nil, luaErr("malformed register_function")
			}})
	}
	steps, depth := 0, 0
	env := &scriptEnv{scope: scope, steps: &steps, depth: &depth}
	if _, _, err := env.execBlock(stmts); err != nil {
		return nil, err
	}
	if len(captured) == 0 {
		return nil, fmt.Errorf("no functions registered")
	}
	return captured, nil
}

func writeScriptValue(w io.Writer, v any) {
	switch t := unwrap(v).(type) {
	case nil:
		nilBulk(w)
	case bool:
		if t {
			intReply(w, 1)
		} else {
			nilBulk(w)
		}
	case string:
		bulk(w, t)
	case int:
		intReply(w, int64(t))
	case int64:
		intReply(w, t)
	case float64:
		if t == math.Trunc(t) && !math.IsInf(t, 0) {
			intReply(w, int64(t))
		} else {
			bulk(w, formatScore(t))
		}
	case *luaTable:
		if len(t.arr) == 0 {
			if msg, ok := t.getField("err").(string); ok {
				errReply(w, msg)
				return
			}
			if msg, ok := t.getField("ok").(string); ok {
				simple(w, msg)
				return
			}
			keys := make([]string, 0, len(t.hash))
			for enc := range t.hash {
				keys = append(keys, enc)
			}
			sort.Strings(keys)
			arrayHdr(w, 2*len(keys))
			for _, enc := range keys {
				bulk(w, scriptToString(decodeKey(enc)))
				writeScriptValue(w, t.hash[enc])
			}
			return
		}
		arrayHdr(w, len(t.arr))
		for _, e := range t.arr {
			writeScriptValue(w, e)
		}
	case *luaFunc:
		nilBulk(w) // functions have no RESP form (documented subset)
	case []any:
		arrayHdr(w, len(t))
		for _, e := range t {
			writeScriptValue(w, e)
		}
	case []string:
		arrayHdr(w, len(t))
		for _, e := range t {
			bulk(w, e)
		}
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		arrayHdr(w, 2*len(keys))
		for _, k := range keys {
			bulk(w, k)
			writeScriptValue(w, t[k])
		}
	default:
		bulk(w, fmt.Sprintf("%v", t))
	}
}

// redisCall executes a command from a script.
func (env *scriptEnv) redisCall(args []any, pcall bool) (any, error) {
	fail := func(err error) (any, error) {
		if pcall {
			t := newLuaTable()
			t.setField("err", err.Error())
			return t, nil
		}
		return nil, err
	}
	if env.s == nil || env.cn == nil {
		return fail(luaErr("redis.call is not available here"))
	}
	if len(args) == 0 {
		return fail(luaErr("redis.call needs a command name"))
	}
	strs := make([]string, len(args))
	for i, a := range args {
		strs[i] = scriptToStringEnv(env, unwrap(a))
	}
	cmd := strings.ToUpper(strs[0])
	switch cmd {
	case "SUBSCRIBE", "PSUBSCRIBE", "UNSUBSCRIBE", "PUNSUBSCRIBE", "MULTI",
		"EXEC", "DISCARD", "WATCH", "QUIT", "RESET", "AUTH", "SELECT",
		"HELLO", "EVAL", "EVALSHA", "FCALL", "SAVE", "BGSAVE",
		"BGREWRITEAOF", "REPLICAOF", "SLAVEOF", "PSYNC", "WAIT":
		return fail(luaErr("command '%s' is not allowed from scripts", strings.ToLower(cmd)))
	}
	if env.cn.scriptRO {
		for _, c := range commandCategories[cmd] {
			if c == "write" {
				return fail(luaErr("command '%s' is not allowed from read-only scripts", strings.ToLower(cmd)))
			}
		}
	}
	var buf bytes.Buffer
	env.s.execute(env.cn, &buf, cmd, strs)
	v, err := readReply(bufio.NewReader(bytes.NewReader(buf.Bytes())))
	if err != nil {
		return fail(err)
	}
	return replyToScript(v), nil
}

// replyToScript: nil reply -> false (Redis Lua convention).
func replyToScript(v any) any {
	switch t := v.(type) {
	case nil:
		return false
	case int64:
		return float64(t)
	case []any:
		out := newLuaTable()
		for _, e := range t {
			out.arr = append(out.arr, replyToScript(e))
		}
		return out
	default:
		return v
	}
}

// ---- globals and libraries ----

func builtin(name string, fn func(env *scriptEnv, args []any) (any, error)) *luaFunc {
	return &luaFunc{name: name, builtin: fn}
}

func argNum(args []any, i int, fname string) (float64, error) {
	if i >= len(args) {
		return 0, luaErr("bad argument #%d to '%s' (number expected)", i+1, fname)
	}
	n, ok := scriptNumber(args[i])
	if !ok {
		return 0, luaErr("bad argument #%d to '%s' (number expected)", i+1, fname)
	}
	return n, nil
}

func argStr(args []any, i int, fname string) (string, error) {
	if i >= len(args) {
		return "", luaErr("bad argument #%d to '%s' (string expected)", i+1, fname)
	}
	switch t := unwrap(args[i]).(type) {
	case string:
		return t, nil
	case float64:
		return scriptToString(t), nil
	}
	return "", luaErr("bad argument #%d to '%s' (string expected)", i+1, fname)
}

func argTable(args []any, i int, fname string) (*luaTable, error) {
	if i < len(args) {
		if t, ok := unwrap(args[i]).(*luaTable); ok {
			return t, nil
		}
	}
	return nil, luaErr("bad argument #%d to '%s' (table expected)", i+1, fname)
}

var luaRand = rand.New(rand.NewSource(time.Now().UnixNano()))

func luaGlobals() *luaScope {
	g := &luaScope{vars: map[string]any{}}
	set := func(name string, v any) { g.vars[name] = v }
	set("_VERSION", "Lua 5.1 (sutra subset)")
	set("tostring", builtin("tostring", func(env *scriptEnv, args []any) (any, error) {
		if len(args) == 0 {
			return "nil", nil
		}
		return scriptToStringEnv(env, args[0]), nil
	}))
	set("tonumber", builtin("tonumber", func(env *scriptEnv, args []any) (any, error) {
		if len(args) == 0 {
			return nil, nil
		}
		if len(args) > 1 {
			base, err := argNum(args, 1, "tonumber")
			if err != nil {
				return nil, err
			}
			s, err := argStr(args, 0, "tonumber")
			if err != nil {
				return nil, err
			}
			n, err := strconv.ParseInt(strings.TrimSpace(s), int(base), 64)
			if err != nil {
				return nil, nil
			}
			return float64(n), nil
		}
		if n, ok := scriptNumber(args[0]); ok {
			return n, nil
		}
		return nil, nil
	}))
	set("type", builtin("type", func(env *scriptEnv, args []any) (any, error) {
		if len(args) == 0 {
			return nil, luaErr("bad argument #1 to 'type'")
		}
		return luaType(args[0]), nil
	}))
	set("pcall", builtin("pcall", func(env *scriptEnv, args []any) (any, error) {
		if len(args) == 0 {
			return luaMulti{false, "pcall needs a function"}, nil
		}
		v, err := callValue(env, args[0], args[1:])
		if err != nil {
			if err == errBreak {
				return nil, err
			}
			return luaMulti{false, err.Error()}, nil
		}
		if m, ok := v.(luaMulti); ok {
			return append(luaMulti{true}, m...), nil
		}
		return luaMulti{true, v}, nil
	}))
	set("error", builtin("error", func(env *scriptEnv, args []any) (any, error) {
		msg := ""
		if len(args) > 0 {
			msg = scriptToStringEnv(env, args[0])
		}
		return nil, luaErr("%s", msg)
	}))
	set("assert", builtin("assert", func(env *scriptEnv, args []any) (any, error) {
		if len(args) == 0 || !scriptTruthy(args[0]) {
			msg := "assertion failed!"
			if len(args) > 1 {
				msg = scriptToStringEnv(env, args[1])
			}
			return nil, luaErr("%s", msg)
		}
		return luaMulti(args), nil
	}))
	set("print", builtin("print", func(env *scriptEnv, args []any) (any, error) {
		return nil, nil // server-side scripts have no stdout
	}))
	set("select", builtin("select", func(env *scriptEnv, args []any) (any, error) {
		if len(args) == 0 {
			return nil, luaErr("bad argument #1 to 'select'")
		}
		if s, ok := unwrap(args[0]).(string); ok && s == "#" {
			return float64(len(args) - 1), nil
		}
		n, err := argNum(args, 0, "select")
		if err != nil {
			return nil, err
		}
		i := int(n)
		if i < 0 {
			i = len(args) + i
		}
		if i < 1 {
			return nil, luaErr("bad argument #1 to 'select' (index out of range)")
		}
		if i >= len(args) {
			return luaMulti{}, nil
		}
		return luaMulti(args[i:]), nil
	}))
	unpackFn := builtin("unpack", func(env *scriptEnv, args []any) (any, error) {
		t, err := argTable(args, 0, "unpack")
		if err != nil {
			return nil, err
		}
		lo, hi := 1, t.length()
		if len(args) > 1 {
			n, err := argNum(args, 1, "unpack")
			if err != nil {
				return nil, err
			}
			lo = int(n)
		}
		if len(args) > 2 {
			n, err := argNum(args, 2, "unpack")
			if err != nil {
				return nil, err
			}
			hi = int(n)
		}
		var out luaMulti
		for i := lo; i <= hi; i++ {
			out = append(out, t.rawGet(float64(i)))
		}
		return out, nil
	})
	set("unpack", unpackFn)
	set("pairs", builtin("pairs", func(env *scriptEnv, args []any) (any, error) {
		t, err := argTable(args, 0, "pairs")
		if err != nil {
			return nil, err
		}
		if mm := t.metamethod("__pairs"); mm != nil {
			return callValue(env, mm, []any{t})
		}
		keys := tableKeys(t)
		idx := 0
		iter := builtin("pairs-iter", func(env *scriptEnv, args []any) (any, error) {
			if idx >= len(keys) {
				return nil, nil
			}
			k := keys[idx]
			idx++
			return luaMulti{k, t.rawGet(k)}, nil
		})
		return luaMulti{iter, t, nil}, nil
	}))
	set("ipairs", builtin("ipairs", func(env *scriptEnv, args []any) (any, error) {
		t, err := argTable(args, 0, "ipairs")
		if err != nil {
			return nil, err
		}
		idx := 0
		iter := builtin("ipairs-iter", func(env *scriptEnv, args []any) (any, error) {
			idx++
			v := t.rawGet(float64(idx))
			if v == nil {
				return nil, nil
			}
			return luaMulti{float64(idx), v}, nil
		})
		return luaMulti{iter, t, float64(0)}, nil
	}))
	set("next", builtin("next", func(env *scriptEnv, args []any) (any, error) {
		t, err := argTable(args, 0, "next")
		if err != nil {
			return nil, err
		}
		keys := tableKeys(t)
		if len(args) < 2 || unwrap(args[1]) == nil {
			if len(keys) == 0 {
				return nil, nil
			}
			return luaMulti{keys[0], t.rawGet(keys[0])}, nil
		}
		for i, k := range keys {
			if luaEqual(k, args[1]) {
				if i+1 >= len(keys) {
					return nil, nil
				}
				return luaMulti{keys[i+1], t.rawGet(keys[i+1])}, nil
			}
		}
		return nil, luaErr("invalid key to 'next'")
	}))
	set("setmetatable", builtin("setmetatable", func(env *scriptEnv, args []any) (any, error) {
		t, err := argTable(args, 0, "setmetatable")
		if err != nil {
			return nil, err
		}
		if len(args) < 2 || unwrap(args[1]) == nil {
			t.meta = nil
			return t, nil
		}
		mt, err := argTable(args, 1, "setmetatable")
		if err != nil {
			return nil, err
		}
		t.meta = mt
		return t, nil
	}))
	set("getmetatable", builtin("getmetatable", func(env *scriptEnv, args []any) (any, error) {
		if t, ok := unwrap(args[0]).(*luaTable); ok && t.meta != nil {
			if prot := t.meta.getField("__metatable"); prot != nil {
				return prot, nil
			}
			return t.meta, nil
		}
		return nil, nil
	}))
	set("rawget", builtin("rawget", func(env *scriptEnv, args []any) (any, error) {
		t, err := argTable(args, 0, "rawget")
		if err != nil {
			return nil, err
		}
		if len(args) < 2 {
			return nil, luaErr("bad argument #2 to 'rawget'")
		}
		return t.rawGet(args[1]), nil
	}))
	set("rawset", builtin("rawset", func(env *scriptEnv, args []any) (any, error) {
		t, err := argTable(args, 0, "rawset")
		if err != nil {
			return nil, err
		}
		if len(args) < 3 {
			return nil, luaErr("bad argument #3 to 'rawset'")
		}
		t.rawSet(args[1], args[2])
		return t, nil
	}))
	set("rawequal", builtin("rawequal", func(env *scriptEnv, args []any) (any, error) {
		if len(args) < 2 {
			return false, nil
		}
		return luaEqual(args[0], args[1]), nil
	}))
	set("rawlen", builtin("rawlen", func(env *scriptEnv, args []any) (any, error) {
		switch t := unwrap(args[0]).(type) {
		case string:
			return float64(len(t)), nil
		case *luaTable:
			return float64(t.length()), nil
		}
		return nil, luaErr("bad argument #1 to 'rawlen'")
	}))

	// redis table
	redis := newLuaTable()
	redis.setField("call", builtin("redis.call", func(env *scriptEnv, args []any) (any, error) {
		return env.redisCall(args, false)
	}))
	redis.setField("pcall", builtin("redis.pcall", func(env *scriptEnv, args []any) (any, error) {
		return env.redisCall(args, true)
	}))
	redis.setField("log", builtin("redis.log", func(env *scriptEnv, args []any) (any, error) {
		return nil, nil
	}))
	redis.setField("status_reply", builtin("redis.status_reply", func(env *scriptEnv, args []any) (any, error) {
		t := newLuaTable()
		if len(args) > 0 {
			t.setField("ok", scriptToStringEnv(env, args[0]))
		}
		return t, nil
	}))
	redis.setField("error_reply", builtin("redis.error_reply", func(env *scriptEnv, args []any) (any, error) {
		t := newLuaTable()
		if len(args) > 0 {
			t.setField("err", scriptToStringEnv(env, args[0]))
		}
		return t, nil
	}))
	redis.setField("sha1hex", builtin("redis.sha1hex", func(env *scriptEnv, args []any) (any, error) {
		s, err := argStr(args, 0, "redis.sha1hex")
		if err != nil {
			return nil, err
		}
		sum := sha1.Sum([]byte(s))
		return hex.EncodeToString(sum[:]), nil
	}))
	redis.setField("replicate_commands", builtin("redis.replicate_commands", func(env *scriptEnv, args []any) (any, error) {
		return true, nil
	}))
	redis.setField("register_function", builtin("redis.register_function", func(env *scriptEnv, args []any) (any, error) {
		return nil, luaErr("redis.register_function is only valid in FUNCTION LOAD")
	}))
	for i, lvl := range []string{"LOG_DEBUG", "LOG_VERBOSE", "LOG_NOTICE", "LOG_WARNING"} {
		redis.setField(lvl, float64(i))
	}
	set("redis", redis)
	set("string", luaStringLib())
	set("table", luaTableLib(unpackFn))
	set("math", luaMathLib())
	set("cjson", luaCJSONLib())
	osLib := newLuaTable()
	osLib.setField("time", builtin("os.time", func(env *scriptEnv, args []any) (any, error) {
		return float64(time.Now().Unix()), nil
	}))
	osLib.setField("clock", builtin("os.clock", func(env *scriptEnv, args []any) (any, error) {
		return float64(time.Now().UnixNano()) / 1e9, nil
	}))
	set("os", osLib)
	return g
}

// tableKeys lists keys deterministically: array indices, then hash keys
// sorted by encoded form (Lua leaves order unspecified).
func tableKeys(t *luaTable) []any {
	var keys []any
	for i, v := range t.arr {
		if v != nil {
			keys = append(keys, float64(i+1))
		}
	}
	var encs []string
	for enc := range t.hash {
		encs = append(encs, enc)
	}
	sort.Strings(encs)
	for _, enc := range encs {
		keys = append(keys, decodeKey(enc))
	}
	return keys
}

func luaEqual(a, b any) bool {
	a, b = unwrap(a), unwrap(b)
	if an, ok := a.(float64); ok {
		bn, ok := b.(float64)
		return ok && an == bn
	}
	switch at := a.(type) {
	case nil:
		return b == nil
	case bool:
		bt, ok := b.(bool)
		return ok && at == bt
	case string:
		bt, ok := b.(string)
		return ok && at == bt
	case *luaTable:
		bt, ok := b.(*luaTable)
		return ok && at == bt
	case *luaFunc:
		bt, ok := b.(*luaFunc)
		return ok && at == bt
	}
	return false
}

// ---- string library ----

func luaSubIndex(i, n int) int {
	if i < 0 {
		i = n + i + 1
	}
	if i < 1 {
		i = 1
	}
	if i > n+1 {
		i = n + 1
	}
	return i
}

func luaStringLib() *luaTable {
	lib := newLuaTable()
	set := func(name string, fn func(env *scriptEnv, args []any) (any, error)) {
		lib.setField(name, builtin("string."+name, fn))
	}
	set("len", func(env *scriptEnv, args []any) (any, error) {
		s, err := argStr(args, 0, "string.len")
		return float64(len(s)), err
	})
	set("upper", func(env *scriptEnv, args []any) (any, error) {
		s, err := argStr(args, 0, "string.upper")
		return strings.ToUpper(s), err
	})
	set("lower", func(env *scriptEnv, args []any) (any, error) {
		s, err := argStr(args, 0, "string.lower")
		return strings.ToLower(s), err
	})
	set("reverse", func(env *scriptEnv, args []any) (any, error) {
		s, err := argStr(args, 0, "string.reverse")
		if err != nil {
			return nil, err
		}
		b := []byte(s)
		for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
			b[i], b[j] = b[j], b[i]
		}
		return string(b), nil
	})
	set("rep", func(env *scriptEnv, args []any) (any, error) {
		s, err := argStr(args, 0, "string.rep")
		if err != nil {
			return nil, err
		}
		n, err := argNum(args, 1, "string.rep")
		if err != nil {
			return nil, err
		}
		sep := ""
		if len(args) > 2 {
			sep, _ = argStr(args, 2, "string.rep")
		}
		if n <= 0 {
			return "", nil
		}
		if int(n)*(len(s)+len(sep)) > 16<<20 {
			return nil, luaErr("resulting string too large")
		}
		parts := make([]string, int(n))
		for i := range parts {
			parts[i] = s
		}
		return strings.Join(parts, sep), nil
	})
	set("sub", func(env *scriptEnv, args []any) (any, error) {
		s, err := argStr(args, 0, "string.sub")
		if err != nil {
			return nil, err
		}
		iF, err := argNum(args, 1, "string.sub")
		if err != nil {
			return nil, err
		}
		j := len(s)
		if len(args) > 2 {
			jF, err := argNum(args, 2, "string.sub")
			if err != nil {
				return nil, err
			}
			j = int(jF)
			if j < 0 {
				j = len(s) + j + 1
			}
		}
		i := luaSubIndex(int(iF), len(s))
		if j > len(s) {
			j = len(s)
		}
		if i > j {
			return "", nil
		}
		return s[i-1 : j], nil
	})
	set("byte", func(env *scriptEnv, args []any) (any, error) {
		s, err := argStr(args, 0, "string.byte")
		if err != nil {
			return nil, err
		}
		i, j := 1, 1
		if len(args) > 1 {
			n, err := argNum(args, 1, "string.byte")
			if err != nil {
				return nil, err
			}
			i = luaSubIndex(int(n), len(s))
			j = i
		}
		if len(args) > 2 {
			n, err := argNum(args, 2, "string.byte")
			if err != nil {
				return nil, err
			}
			j = int(n)
			if j < 0 {
				j = len(s) + j + 1
			}
			if j > len(s) {
				j = len(s)
			}
		}
		var out luaMulti
		for k := i; k <= j && k <= len(s); k++ {
			out = append(out, float64(s[k-1]))
		}
		return out, nil
	})
	set("char", func(env *scriptEnv, args []any) (any, error) {
		var b []byte
		for i := range args {
			n, err := argNum(args, i, "string.char")
			if err != nil {
				return nil, err
			}
			b = append(b, byte(int(n)))
		}
		return string(b), nil
	})
	set("format", func(env *scriptEnv, args []any) (any, error) {
		return luaFormat(env, args)
	})
	set("find", func(env *scriptEnv, args []any) (any, error) {
		s, err := argStr(args, 0, "string.find")
		if err != nil {
			return nil, err
		}
		pat, err := argStr(args, 1, "string.find")
		if err != nil {
			return nil, err
		}
		init := 1
		if len(args) > 2 {
			n, err := argNum(args, 2, "string.find")
			if err != nil {
				return nil, err
			}
			init = luaSubIndex(int(n), len(s))
		}
		plain := len(args) > 3 && scriptTruthy(args[3])
		sub := s[init-1:]
		if plain {
			i := strings.Index(sub, pat)
			if i < 0 {
				return nil, nil
			}
			return luaMulti{float64(init + i), float64(init + i + len(pat) - 1)}, nil
		}
		re, err := luaPattern(pat)
		if err != nil {
			return nil, err
		}
		loc := re.FindStringSubmatchIndex(sub)
		if loc == nil {
			return nil, nil
		}
		out := luaMulti{float64(init + loc[0]), float64(init + loc[1] - 1)}
		for k := 2; k+1 < len(loc); k += 2 {
			if loc[k] < 0 {
				out = append(out, false)
			} else {
				out = append(out, sub[loc[k]:loc[k+1]])
			}
		}
		return out, nil
	})
	matchFn := func(fname string) func(env *scriptEnv, args []any) (any, error) {
		return func(env *scriptEnv, args []any) (any, error) {
			s, err := argStr(args, 0, fname)
			if err != nil {
				return nil, err
			}
			pat, err := argStr(args, 1, fname)
			if err != nil {
				return nil, err
			}
			init := 1
			if len(args) > 2 {
				n, err := argNum(args, 2, fname)
				if err != nil {
					return nil, err
				}
				init = luaSubIndex(int(n), len(s))
			}
			re, err := luaPattern(pat)
			if err != nil {
				return nil, err
			}
			m := re.FindStringSubmatch(s[init-1:])
			if m == nil {
				return nil, nil
			}
			if len(m) == 1 {
				return m[0], nil
			}
			out := make(luaMulti, len(m)-1)
			for i := 1; i < len(m); i++ {
				out[i-1] = m[i]
			}
			return out, nil
		}
	}
	set("match", matchFn("string.match"))
	set("gmatch", func(env *scriptEnv, args []any) (any, error) {
		s, err := argStr(args, 0, "string.gmatch")
		if err != nil {
			return nil, err
		}
		pat, err := argStr(args, 1, "string.gmatch")
		if err != nil {
			return nil, err
		}
		re, err := luaPattern(pat)
		if err != nil {
			return nil, err
		}
		matches := re.FindAllStringSubmatch(s, -1)
		idx := 0
		return builtin("gmatch-iter", func(env *scriptEnv, args []any) (any, error) {
			if idx >= len(matches) {
				return nil, nil
			}
			m := matches[idx]
			idx++
			if len(m) == 1 {
				return m[0], nil
			}
			out := make(luaMulti, len(m)-1)
			for i := 1; i < len(m); i++ {
				out[i-1] = m[i]
			}
			return out, nil
		}), nil
	})
	set("gsub", func(env *scriptEnv, args []any) (any, error) {
		s, err := argStr(args, 0, "string.gsub")
		if err != nil {
			return nil, err
		}
		pat, err := argStr(args, 1, "string.gsub")
		if err != nil {
			return nil, err
		}
		if len(args) < 3 {
			return nil, luaErr("bad argument #3 to 'string.gsub'")
		}
		limit := -1
		if len(args) > 3 {
			n, err := argNum(args, 3, "string.gsub")
			if err != nil {
				return nil, err
			}
			limit = int(n)
		}
		re, err := luaPattern(pat)
		if err != nil {
			return nil, err
		}
		var b strings.Builder
		last, count := 0, 0
		for _, loc := range re.FindAllStringSubmatchIndex(s, -1) {
			if limit >= 0 && count >= limit {
				break
			}
			b.WriteString(s[last:loc[0]])
			whole := s[loc[0]:loc[1]]
			var caps []string
			for k := 2; k+1 < len(loc); k += 2 {
				if loc[k] < 0 {
					caps = append(caps, "")
				} else {
					caps = append(caps, s[loc[k]:loc[k+1]])
				}
			}
			repl := ""
			switch r := unwrap(args[2]).(type) {
			case string:
				repl = expandGsubRepl(r, whole, caps)
			case float64:
				repl = expandGsubRepl(scriptToString(r), whole, caps)
			case *luaFunc:
				callArgs := []any{}
				if len(caps) > 0 {
					for _, c := range caps {
						callArgs = append(callArgs, c)
					}
				} else {
					callArgs = append(callArgs, whole)
				}
				v, err := r.call(env, callArgs)
				if err != nil {
					return nil, err
				}
				if unwrap(v) == nil || unwrap(v) == false {
					repl = whole
				} else {
					repl = scriptToStringEnv(env, v)
				}
			case *luaTable:
				key := whole
				if len(caps) > 0 {
					key = caps[0]
				}
				v, err := r.index(env, key)
				if err != nil {
					return nil, err
				}
				if v == nil || v == false {
					repl = whole
				} else {
					repl = scriptToStringEnv(env, v)
				}
			default:
				return nil, luaErr("bad argument #3 to 'string.gsub' (string/function/table expected)")
			}
			b.WriteString(repl)
			last = loc[1]
			count++
			if loc[1] == loc[0] && last < len(s) {
				// empty match: copy one byte to avoid stalling
				b.WriteByte(s[last])
				last++
			}
		}
		b.WriteString(s[last:])
		return luaMulti{b.String(), float64(count)}, nil
	})
	return lib
}

func expandGsubRepl(repl, whole string, caps []string) string {
	var b strings.Builder
	for i := 0; i < len(repl); i++ {
		if repl[i] == '%' && i+1 < len(repl) {
			i++
			switch {
			case repl[i] == '%':
				b.WriteByte('%')
			case repl[i] == '0':
				b.WriteString(whole)
			case repl[i] >= '1' && repl[i] <= '9':
				if idx := int(repl[i] - '1'); idx < len(caps) {
					b.WriteString(caps[idx])
				}
			default:
				b.WriteByte(repl[i])
			}
			continue
		}
		b.WriteByte(repl[i])
	}
	return b.String()
}

// luaFormat implements string.format subset: %d %i %u %f %e %E %g %G
// %s %q %c %x %X %o %% with flags/width/precision passed to Go fmt.
func luaFormat(env *scriptEnv, args []any) (any, error) {
	format, err := argStr(args, 0, "string.format")
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	argi := 1
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			b.WriteByte(format[i])
			continue
		}
		j := i + 1
		for j < len(format) && strings.ContainsRune("-+ #0", rune(format[j])) {
			j++
		}
		for j < len(format) && format[j] >= '0' && format[j] <= '9' {
			j++
		}
		if j < len(format) && format[j] == '.' {
			j++
			for j < len(format) && format[j] >= '0' && format[j] <= '9' {
				j++
			}
		}
		if j >= len(format) {
			return nil, luaErr("invalid option '%%' to 'format'")
		}
		verb := format[j]
		spec := format[i:j] // % + flags/width/precision
		i = j
		if verb == '%' {
			b.WriteByte('%')
			continue
		}
		if argi >= len(args) {
			return nil, luaErr("bad argument #%d to 'string.format' (no value)", argi+1)
		}
		v := args[argi]
		argi++
		switch verb {
		case 'd', 'i', 'u', 'x', 'X', 'o', 'c':
			n, ok := scriptNumber(v)
			if !ok {
				return nil, luaErr("bad argument to 'string.format' (number expected)")
			}
			gv := verb
			if gv == 'i' || gv == 'u' {
				gv = 'd'
			}
			b.WriteString(fmt.Sprintf(spec+string(gv), int64(n)))
		case 'f', 'e', 'E', 'g', 'G':
			n, ok := scriptNumber(v)
			if !ok {
				return nil, luaErr("bad argument to 'string.format' (number expected)")
			}
			b.WriteString(fmt.Sprintf(spec+string(verb), n))
		case 's':
			b.WriteString(fmt.Sprintf(spec+"s", scriptToStringEnv(env, v)))
		case 'q':
			s, err := argStr([]any{v}, 0, "string.format")
			if err != nil {
				return nil, err
			}
			b.WriteString(strconv.Quote(s))
		default:
			return nil, luaErr("invalid option '%%%c' to 'format'", verb)
		}
	}
	return b.String(), nil
}

var luaClasses = map[byte]string{
	'a': "A-Za-z", 'c': "\\x00-\\x1f\\x7f", 'd': "0-9",
	'g': "\\x21-\\x7e", 'l': "a-z", 'p': "!-/:-@\\[-`{-~",
	's': " \\t\\n\\v\\f\\r", 'u': "A-Z", 'w': "A-Za-z0-9", 'x': "0-9A-Fa-f",
}

// luaPattern translates a Lua pattern subset to a Go regexp. Unsupported:
// %b, %f, backreferences %1-%9 in the pattern.
func luaPattern(pat string) (*regexp.Regexp, error) {
	var b strings.Builder
	b.WriteString("(?s)")
	i := 0
	if i < len(pat) && pat[i] == '^' {
		b.WriteByte('^')
		i++
	}
	// Quantifiers (* + - ?) only apply after a pattern item (char,
	// class, set, '.'); after a capture or another quantifier they
	// are literal characters, as in Lua.
	quantifiable := false
	for ; i < len(pat); i++ {
		c := pat[i]
		switch {
		case c == '$' && i == len(pat)-1:
			b.WriteByte('$')
			quantifiable = false
		case c == '.':
			b.WriteByte('.')
			quantifiable = true
		case c == '%':
			if i+1 >= len(pat) {
				return nil, luaErr("malformed pattern (ends with '%%')")
			}
			i++
			e := pat[i]
			switch {
			case e == 'b' || e == 'f':
				return nil, luaErr("pattern %%%c is not supported in this subset", e)
			case e >= '1' && e <= '9':
				return nil, luaErr("pattern backreferences are not supported in this subset")
			default:
				if cls, ok := luaClasses[lowerByte(e)]; ok {
					if e >= 'A' && e <= 'Z' {
						b.WriteString("[^" + cls + "]")
					} else {
						b.WriteString("[" + cls + "]")
					}
				} else {
					b.WriteString(regexp.QuoteMeta(string(e)))
				}
			}
			quantifiable = true
		case c == '[':
			j := i + 1
			neg := false
			if j < len(pat) && pat[j] == '^' {
				neg = true
				j++
			}
			var cls strings.Builder
			if j < len(pat) && pat[j] == ']' {
				cls.WriteString("\\]")
				j++
			}
			for ; j < len(pat) && pat[j] != ']'; j++ {
				if pat[j] == '%' && j+1 < len(pat) {
					j++
					e := pat[j]
					if inner, ok := luaClasses[lowerByte(e)]; ok {
						if e >= 'A' && e <= 'Z' {
							return nil, luaErr("negated class in set is not supported in this subset")
						}
						cls.WriteString(inner)
					} else {
						cls.WriteString(regexp.QuoteMeta(string(e)))
					}
					continue
				}
				if strings.ContainsRune("\\]^[", rune(pat[j])) {
					cls.WriteByte('\\')
				}
				cls.WriteByte(pat[j])
			}
			if j >= len(pat) {
				return nil, luaErr("malformed pattern (missing ']')")
			}
			b.WriteByte('[')
			if neg {
				b.WriteByte('^')
			}
			b.WriteString(cls.String())
			b.WriteByte(']')
			i = j
			quantifiable = true
		case c == '(' || c == ')':
			b.WriteByte(c)
			quantifiable = false
		case (c == '*' || c == '+' || c == '?' || c == '-') && quantifiable:
			if c == '-' {
				b.WriteString("*?")
			} else {
				b.WriteByte(c)
			}
			quantifiable = false
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
			quantifiable = true
		}
	}
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil, luaErr("malformed pattern: %s", err.Error())
	}
	return re, nil
}

func lowerByte(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 32
	}
	return c
}

// ---- table library ----

func luaTableLib(unpackFn *luaFunc) *luaTable {
	lib := newLuaTable()
	set := func(name string, fn func(env *scriptEnv, args []any) (any, error)) {
		lib.setField(name, builtin("table."+name, fn))
	}
	set("insert", func(env *scriptEnv, args []any) (any, error) {
		t, err := argTable(args, 0, "table.insert")
		if err != nil {
			return nil, err
		}
		if len(args) == 2 {
			t.arr = append(t.arr, unwrap(args[1]))
			return nil, nil
		}
		if len(args) != 3 {
			return nil, luaErr("wrong number of arguments to 'table.insert'")
		}
		posF, err := argNum(args, 1, "table.insert")
		if err != nil {
			return nil, err
		}
		pos := int(posF)
		if pos < 1 || pos > len(t.arr)+1 {
			return nil, luaErr("bad argument #2 to 'table.insert' (position out of bounds)")
		}
		t.arr = append(t.arr, nil)
		copy(t.arr[pos:], t.arr[pos-1:])
		t.arr[pos-1] = unwrap(args[2])
		return nil, nil
	})
	set("remove", func(env *scriptEnv, args []any) (any, error) {
		t, err := argTable(args, 0, "table.remove")
		if err != nil {
			return nil, err
		}
		pos := t.length()
		if len(args) > 1 {
			n, err := argNum(args, 1, "table.remove")
			if err != nil {
				return nil, err
			}
			pos = int(n)
		}
		if pos < 1 || pos > len(t.arr) {
			return nil, nil
		}
		v := t.arr[pos-1]
		t.arr = append(t.arr[:pos-1], t.arr[pos:]...)
		return v, nil
	})
	set("concat", func(env *scriptEnv, args []any) (any, error) {
		t, err := argTable(args, 0, "table.concat")
		if err != nil {
			return nil, err
		}
		sep := ""
		if len(args) > 1 {
			sep, _ = argStr(args, 1, "table.concat")
		}
		lo, hi := 1, t.length()
		if len(args) > 2 {
			n, err := argNum(args, 2, "table.concat")
			if err != nil {
				return nil, err
			}
			lo = int(n)
		}
		if len(args) > 3 {
			n, err := argNum(args, 3, "table.concat")
			if err != nil {
				return nil, err
			}
			hi = int(n)
		}
		var parts []string
		for i := lo; i <= hi; i++ {
			v := t.rawGet(float64(i))
			switch v.(type) {
			case string, float64:
				parts = append(parts, scriptToString(v))
			default:
				return nil, luaErr("invalid value in table for 'concat'")
			}
		}
		return strings.Join(parts, sep), nil
	})
	set("sort", func(env *scriptEnv, args []any) (any, error) {
		t, err := argTable(args, 0, "table.sort")
		if err != nil {
			return nil, err
		}
		n := t.length()
		elems := append([]any(nil), t.arr[:n]...)
		var sortErr error
		less := func(a, b any) bool {
			if sortErr != nil {
				return false
			}
			if len(args) > 1 && unwrap(args[1]) != nil {
				v, err := callValue(env, args[1], []any{a, b})
				if err != nil {
					sortErr = err
					return false
				}
				return scriptTruthy(v)
			}
			r, err := luaCompare(env, "<", a, b)
			if err != nil {
				sortErr = err
				return false
			}
			return scriptTruthy(r)
		}
		sort.SliceStable(elems, func(i, j int) bool { return less(elems[i], elems[j]) })
		if sortErr != nil {
			return nil, sortErr
		}
		copy(t.arr, elems)
		return nil, nil
	})
	lib.setField("unpack", unpackFn)
	set("pack", func(env *scriptEnv, args []any) (any, error) {
		t := newLuaTable()
		for _, a := range args {
			t.arr = append(t.arr, unwrap(a))
		}
		t.setField("n", float64(len(args)))
		return t, nil
	})
	set("maxn", func(env *scriptEnv, args []any) (any, error) {
		t, err := argTable(args, 0, "table.maxn")
		if err != nil {
			return nil, err
		}
		return float64(len(t.arr)), nil
	})
	return lib
}

// ---- math library ----

func luaMathLib() *luaTable {
	lib := newLuaTable()
	one := func(name string, f func(float64) float64) {
		lib.setField(name, builtin("math."+name, func(env *scriptEnv, args []any) (any, error) {
			n, err := argNum(args, 0, "math."+name)
			if err != nil {
				return nil, err
			}
			return f(n), nil
		}))
	}
	one("abs", math.Abs)
	one("ceil", math.Ceil)
	one("floor", math.Floor)
	one("sqrt", math.Sqrt)
	one("exp", math.Exp)
	one("log", math.Log)
	one("log10", math.Log10)
	one("sin", math.Sin)
	one("cos", math.Cos)
	one("tan", math.Tan)
	one("asin", math.Asin)
	one("acos", math.Acos)
	one("atan", math.Atan)
	one("sinh", math.Sinh)
	one("cosh", math.Cosh)
	one("tanh", math.Tanh)
	one("deg", func(x float64) float64 { return x * 180 / math.Pi })
	one("rad", func(x float64) float64 { return x * math.Pi / 180 })
	two := func(name string, f func(a, b float64) float64) {
		lib.setField(name, builtin("math."+name, func(env *scriptEnv, args []any) (any, error) {
			a, err := argNum(args, 0, "math."+name)
			if err != nil {
				return nil, err
			}
			b, err := argNum(args, 1, "math."+name)
			if err != nil {
				return nil, err
			}
			return f(a, b), nil
		}))
	}
	two("pow", math.Pow)
	two("fmod", math.Mod)
	two("atan2", math.Atan2)
	lib.setField("mod", lib.getField("fmod"))
	lib.setField("max", builtin("math.max", func(env *scriptEnv, args []any) (any, error) {
		if len(args) == 0 {
			return nil, luaErr("bad argument #1 to 'math.max'")
		}
		m, err := argNum(args, 0, "math.max")
		if err != nil {
			return nil, err
		}
		for i := 1; i < len(args); i++ {
			n, err := argNum(args, i, "math.max")
			if err != nil {
				return nil, err
			}
			m = math.Max(m, n)
		}
		return m, nil
	}))
	lib.setField("min", builtin("math.min", func(env *scriptEnv, args []any) (any, error) {
		if len(args) == 0 {
			return nil, luaErr("bad argument #1 to 'math.min'")
		}
		m, err := argNum(args, 0, "math.min")
		if err != nil {
			return nil, err
		}
		for i := 1; i < len(args); i++ {
			n, err := argNum(args, i, "math.min")
			if err != nil {
				return nil, err
			}
			m = math.Min(m, n)
		}
		return m, nil
	}))
	lib.setField("modf", builtin("math.modf", func(env *scriptEnv, args []any) (any, error) {
		n, err := argNum(args, 0, "math.modf")
		if err != nil {
			return nil, err
		}
		i, f := math.Modf(n)
		return luaMulti{i, f}, nil
	}))
	lib.setField("frexp", builtin("math.frexp", func(env *scriptEnv, args []any) (any, error) {
		n, err := argNum(args, 0, "math.frexp")
		if err != nil {
			return nil, err
		}
		frac, exp := math.Frexp(n)
		return luaMulti{frac, float64(exp)}, nil
	}))
	lib.setField("ldexp", builtin("math.ldexp", func(env *scriptEnv, args []any) (any, error) {
		a, err := argNum(args, 0, "math.ldexp")
		if err != nil {
			return nil, err
		}
		b, err := argNum(args, 1, "math.ldexp")
		if err != nil {
			return nil, err
		}
		return math.Ldexp(a, int(b)), nil
	}))
	lib.setField("random", builtin("math.random", func(env *scriptEnv, args []any) (any, error) {
		switch len(args) {
		case 0:
			return luaRand.Float64(), nil
		case 1:
			n, err := argNum(args, 0, "math.random")
			if err != nil || n < 1 {
				return nil, luaErr("bad argument #1 to 'math.random' (interval is empty)")
			}
			return float64(luaRand.Intn(int(n)) + 1), nil
		default:
			lo, err := argNum(args, 0, "math.random")
			if err != nil {
				return nil, err
			}
			hi, err := argNum(args, 1, "math.random")
			if err != nil || hi < lo {
				return nil, luaErr("bad argument #2 to 'math.random' (interval is empty)")
			}
			return float64(luaRand.Intn(int(hi-lo)+1) + int(lo)), nil
		}
	}))
	lib.setField("randomseed", builtin("math.randomseed", func(env *scriptEnv, args []any) (any, error) {
		n, err := argNum(args, 0, "math.randomseed")
		if err != nil {
			return nil, err
		}
		luaRand.Seed(int64(n))
		return nil, nil
	}))
	lib.setField("huge", math.Inf(1))
	lib.setField("pi", math.Pi)
	return lib
}

// ---- cjson subset ----

func luaCJSONLib() *luaTable {
	lib := newLuaTable()
	lib.setField("encode", builtin("cjson.encode", func(env *scriptEnv, args []any) (any, error) {
		if len(args) == 0 {
			return nil, luaErr("bad argument #1 to 'cjson.encode'")
		}
		b, err := json.Marshal(luaToJSON(args[0]))
		if err != nil {
			return nil, luaErr("%s", err.Error())
		}
		return string(b), nil
	}))
	lib.setField("decode", builtin("cjson.decode", func(env *scriptEnv, args []any) (any, error) {
		s, err := argStr(args, 0, "cjson.decode")
		if err != nil {
			return nil, err
		}
		var v any
		if err := json.Unmarshal([]byte(s), &v); err != nil {
			return nil, luaErr("%s", err.Error())
		}
		return jsonToLua(v), nil
	}))
	return lib
}

func luaToJSON(v any) any {
	switch t := unwrap(v).(type) {
	case *luaTable:
		if len(t.hash) == 0 {
			out := make([]any, len(t.arr))
			for i, e := range t.arr {
				out[i] = luaToJSON(e)
			}
			return out
		}
		out := map[string]any{}
		for enc, val := range t.hash {
			out[scriptToString(decodeKey(enc))] = luaToJSON(val)
		}
		for i, e := range t.arr {
			if e != nil {
				out[strconv.Itoa(i+1)] = luaToJSON(e)
			}
		}
		return out
	case *luaFunc:
		return nil
	default:
		return t
	}
}

func jsonToLua(v any) any {
	switch t := v.(type) {
	case []any:
		out := newLuaTable()
		for _, e := range t {
			out.arr = append(out.arr, jsonToLua(e))
		}
		return out
	case map[string]any:
		out := newLuaTable()
		for k, val := range t {
			out.setField(k, jsonToLua(val))
		}
		return out
	default:
		return v
	}
}

// ---- lexer ----

type tokKind int

const (
	tokIdent tokKind = iota
	tokNumber
	tokString
	tokSymbol
)

type scriptTok struct {
	kind tokKind
	text string
	pos  int
}

func lexScript(src string) ([]scriptTok, error) {
	var toks []scriptTok
	i := 0
	for i < len(src) {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			i++
		case c == '#' && i == 0:
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '-' && i+1 < len(src) && src[i+1] == '-':
			if i+3 < len(src) && src[i+2] == '[' && src[i+3] == '[' {
				end := strings.Index(src[i+4:], "]]")
				if end < 0 {
					return nil, fmt.Errorf("unterminated block comment")
				}
				i += 4 + end + 2
			} else {
				for i < len(src) && src[i] != '\n' {
					i++
				}
			}
		case c == '[' && i+1 < len(src) && src[i+1] == '[':
			start := i
			end := strings.Index(src[i+2:], "]]")
			if end < 0 {
				return nil, fmt.Errorf("unterminated long string")
			}
			body := src[i+2 : i+2+end]
			body = strings.TrimPrefix(body, "\n")
			toks = append(toks, scriptTok{tokString, body, start})
			i += 2 + end + 2
		case c == '\'' || c == '"':
			quote := c
			start := i
			i++
			var sb strings.Builder
			for i < len(src) && src[i] != quote {
				if src[i] == '\\' && i+1 < len(src) {
					i++
					switch src[i] {
					case 'n':
						sb.WriteByte('\n')
					case 'r':
						sb.WriteByte('\r')
					case 't':
						sb.WriteByte('\t')
					case 'a':
						sb.WriteByte('\a')
					case 'b':
						sb.WriteByte('\b')
					case 'f':
						sb.WriteByte('\f')
					case 'v':
						sb.WriteByte('\v')
					case 'x':
						if i+2 < len(src) {
							if n, err := strconv.ParseUint(src[i+1:i+3], 16, 8); err == nil {
								sb.WriteByte(byte(n))
								i += 2
							}
						}
					default:
						if src[i] >= '0' && src[i] <= '9' {
							n := 0
							for k := 0; k < 3 && i < len(src) && src[i] >= '0' && src[i] <= '9'; k++ {
								n = n*10 + int(src[i]-'0')
								i++
							}
							i--
							sb.WriteByte(byte(n))
						} else {
							sb.WriteByte(src[i])
						}
					}
					i++
					continue
				}
				sb.WriteByte(src[i])
				i++
			}
			if i >= len(src) {
				return nil, fmt.Errorf("unterminated string")
			}
			i++
			toks = append(toks, scriptTok{tokString, sb.String(), start})
		case c >= '0' && c <= '9' || c == '.' && i+1 < len(src) && src[i+1] >= '0' && src[i+1] <= '9':
			start := i
			if c == '0' && i+1 < len(src) && (src[i+1] == 'x' || src[i+1] == 'X') {
				i += 2
				for i < len(src) && isHex(src[i]) {
					i++
				}
			} else {
				for i < len(src) {
					ch := src[i]
					if ch >= '0' && ch <= '9' {
						i++
						continue
					}
					if ch == '.' && !(i+1 < len(src) && src[i+1] == '.') {
						i++
						continue
					}
					if ch == 'e' || ch == 'E' {
						i++
						if i < len(src) && (src[i] == '+' || src[i] == '-') {
							i++
						}
						continue
					}
					break
				}
			}
			toks = append(toks, scriptTok{tokNumber, src[start:i], start})
		case c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			start := i
			for i < len(src) && (src[i] == '_' || src[i] >= 'a' && src[i] <= 'z' ||
				src[i] >= 'A' && src[i] <= 'Z' || src[i] >= '0' && src[i] <= '9') {
				i++
			}
			toks = append(toks, scriptTok{tokIdent, src[start:i], start})
		default:
			start := i
			if i+2 < len(src) && src[i:i+3] == "..." {
				toks = append(toks, scriptTok{tokSymbol, "...", start})
				i += 3
				continue
			}
			two := ""
			if i+1 < len(src) {
				two = src[i : i+2]
			}
			switch two {
			case "==", "~=", "<=", ">=", "..":
				toks = append(toks, scriptTok{tokSymbol, two, start})
				i += 2
			default:
				if strings.ContainsRune("+-*/%^#<>=(){}[],;.:", rune(c)) {
					toks = append(toks, scriptTok{tokSymbol, string(c), start})
					i++
				} else {
					return nil, fmt.Errorf("unexpected character %q", c)
				}
			}
		}
	}
	return toks, nil
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// ---- parser (AST as closures over env) ----

type scriptParser struct {
	toks []scriptTok
	pos  int
}

type stmt func(env *scriptEnv) (val any, returned bool, err error)
type expr func(env *scriptEnv) (any, error)

type lvalue struct {
	set func(env *scriptEnv, v any) error
}

func (p *scriptParser) peek() (scriptTok, bool) {
	if p.pos < len(p.toks) {
		return p.toks[p.pos], true
	}
	return scriptTok{}, false
}
func (p *scriptParser) next() (scriptTok, bool) {
	t, ok := p.peek()
	if ok {
		p.pos++
	}
	return t, ok
}
func tokIs(t scriptTok, text string) bool {
	return t.text == text && t.kind != tokString && t.kind != tokNumber
}
func (p *scriptParser) expect(text string) error {
	t, ok := p.next()
	if !ok || !tokIs(t, text) {
		return fmt.Errorf("expected '%s'", text)
	}
	return nil
}
func (p *scriptParser) accept(text string) bool {
	if t, ok := p.peek(); ok && tokIs(t, text) {
		p.pos++
		return true
	}
	return false
}
func (p *scriptParser) peekIs(text string) bool {
	t, ok := p.peek()
	return ok && tokIs(t, text)
}

func evalExprList(env *scriptEnv, exprs []expr) ([]any, error) {
	var out []any
	for i, e := range exprs {
		v, err := e(env)
		if err != nil {
			return nil, err
		}
		if i == len(exprs)-1 {
			if m, ok := v.(luaMulti); ok {
				out = append(out, m...)
				continue
			}
		}
		out = append(out, unwrap(v))
	}
	return out, nil
}

func (p *scriptParser) parseExprList() ([]expr, error) {
	var out []expr
	for {
		e, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		out = append(out, e)
		if !p.accept(",") {
			return out, nil
		}
	}
}

func (p *scriptParser) parseBlock() ([]stmt, error) {
	var out []stmt
	for {
		t, ok := p.peek()
		if !ok || tokIs(t, "end") || tokIs(t, "else") || tokIs(t, "elseif") || tokIs(t, "until") {
			return out, nil
		}
		if tokIs(t, ";") {
			p.pos++
			continue
		}
		st, err := p.parseStmt()
		if err != nil {
			return nil, err
		}
		out = append(out, st)
	}
}

// parseFuncBody parses "(params) block end" after the function keyword
// (or after a function statement name).
func (p *scriptParser) parseFuncBody() (params []string, vararg bool, body []stmt, err error) {
	if err = p.expect("("); err != nil {
		return nil, false, nil, err
	}
	for !p.peekIs(")") {
		t, ok := p.next()
		if !ok {
			return nil, false, nil, fmt.Errorf("unterminated parameter list")
		}
		if tokIs(t, "...") {
			vararg = true
		} else if t.kind == tokIdent {
			params = append(params, t.text)
		} else {
			return nil, false, nil, fmt.Errorf("expected parameter name")
		}
		if !p.accept(",") {
			break
		}
	}
	if err = p.expect(")"); err != nil {
		return nil, false, nil, err
	}
	body, err = p.parseBlock()
	if err != nil {
		return nil, false, nil, err
	}
	if err = p.expect("end"); err != nil {
		return nil, false, nil, err
	}
	return params, vararg, body, nil
}

func makeFuncExpr(params []string, vararg bool, body []stmt) expr {
	return func(env *scriptEnv) (any, error) {
		return &luaFunc{params: params, vararg: vararg, body: body, scope: env.scope}, nil
	}
}

func (p *scriptParser) parseStmt() (stmt, error) {
	t, _ := p.peek()
	switch {
	case tokIs(t, "return"):
		p.pos++
		if nt, ok := p.peek(); !ok || tokIs(nt, "end") || tokIs(nt, "else") ||
			tokIs(nt, "elseif") || tokIs(nt, "until") || tokIs(nt, ";") {
			return func(env *scriptEnv) (any, bool, error) { return nil, true, nil }, nil
		}
		exprs, err := p.parseExprList()
		if err != nil {
			return nil, err
		}
		return func(env *scriptEnv) (any, bool, error) {
			vals, err := evalExprList(env, exprs)
			if err != nil {
				return nil, true, err
			}
			if len(vals) == 1 {
				return vals[0], true, nil
			}
			return luaMulti(vals), true, nil
		}, nil
	case tokIs(t, "break"):
		p.pos++
		return func(env *scriptEnv) (any, bool, error) { return nil, false, errBreak }, nil
	case tokIs(t, "do"):
		p.pos++
		body, err := p.parseBlock()
		if err != nil {
			return nil, err
		}
		if err := p.expect("end"); err != nil {
			return nil, err
		}
		return func(env *scriptEnv) (any, bool, error) { return env.execScoped(body) }, nil
	case tokIs(t, "local"):
		p.pos++
		if p.accept("function") {
			name, ok := p.next()
			if !ok || name.kind != tokIdent {
				return nil, fmt.Errorf("expected function name after local function")
			}
			params, vararg, body, err := p.parseFuncBody()
			if err != nil {
				return nil, err
			}
			return func(env *scriptEnv) (any, bool, error) {
				// Define first so the closure can recurse.
				env.scope.vars[name.text] = nil
				env.scope.vars[name.text] = &luaFunc{
					params: params, vararg: vararg, body: body,
					scope: env.scope, name: name.text}
				return nil, false, nil
			}, nil
		}
		var names []string
		for {
			name, ok := p.next()
			if !ok || name.kind != tokIdent {
				return nil, fmt.Errorf("expected variable name after local")
			}
			names = append(names, name.text)
			if !p.accept(",") {
				break
			}
		}
		var exprs []expr
		if p.accept("=") {
			var err error
			exprs, err = p.parseExprList()
			if err != nil {
				return nil, err
			}
		}
		return func(env *scriptEnv) (any, bool, error) {
			var vals []any
			if exprs != nil {
				var err error
				vals, err = evalExprList(env, exprs)
				if err != nil {
					return nil, false, err
				}
			}
			for i, name := range names {
				if i < len(vals) {
					env.scope.vars[name] = vals[i]
				} else {
					env.scope.vars[name] = nil
				}
			}
			return nil, false, nil
		}, nil
	case tokIs(t, "function"):
		// function name(.field)*(:method)? (params) body end
		p.pos++
		name, ok := p.next()
		if !ok || name.kind != tokIdent {
			return nil, fmt.Errorf("expected function name")
		}
		var path []string
		method := ""
		for p.accept(".") {
			f, ok := p.next()
			if !ok || f.kind != tokIdent {
				return nil, fmt.Errorf("expected field name")
			}
			path = append(path, f.text)
		}
		if p.accept(":") {
			f, ok := p.next()
			if !ok || f.kind != tokIdent {
				return nil, fmt.Errorf("expected method name")
			}
			method = f.text
		}
		params, vararg, body, err := p.parseFuncBody()
		if err != nil {
			return nil, err
		}
		if method != "" {
			params = append([]string{"self"}, params...)
		}
		return func(env *scriptEnv) (any, bool, error) {
			fn := &luaFunc{params: params, vararg: vararg, body: body,
				scope: env.scope, name: name.text}
			if len(path) == 0 && method == "" {
				env.scope.assign(name.text, fn)
				return nil, false, nil
			}
			// Walk to the parent table; last path element (or the
			// method name) is the field being defined.
			parentPath, field := path, method
			if method == "" {
				parentPath, field = path[:len(path)-1], path[len(path)-1]
			}
			cur, _ := env.scope.lookup(name.text)
			for _, f := range parentPath {
				tbl, ok := unwrap(cur).(*luaTable)
				if !ok {
					return nil, false, luaErr("attempt to index a %s value", luaType(cur))
				}
				var err error
				cur, err = tbl.index(env, f)
				if err != nil {
					return nil, false, err
				}
			}
			tbl, ok := unwrap(cur).(*luaTable)
			if !ok {
				return nil, false, luaErr("attempt to index a %s value", luaType(cur))
			}
			return nil, false, tbl.newIndex(env, field, fn)
		}, nil
	case tokIs(t, "if"):
		p.pos++
		type branch struct {
			cond expr
			body []stmt
		}
		var branches []branch
		cond, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		if err := p.expect("then"); err != nil {
			return nil, err
		}
		body, err := p.parseBlock()
		if err != nil {
			return nil, err
		}
		branches = append(branches, branch{cond, body})
		for p.accept("elseif") {
			c, err := p.parseExpr()
			if err != nil {
				return nil, err
			}
			if err := p.expect("then"); err != nil {
				return nil, err
			}
			b, err := p.parseBlock()
			if err != nil {
				return nil, err
			}
			branches = append(branches, branch{c, b})
		}
		var elseBody []stmt
		if p.accept("else") {
			elseBody, err = p.parseBlock()
			if err != nil {
				return nil, err
			}
		}
		if err := p.expect("end"); err != nil {
			return nil, err
		}
		return func(env *scriptEnv) (any, bool, error) {
			for _, br := range branches {
				c, err := br.cond(env)
				if err != nil {
					return nil, false, err
				}
				if scriptTruthy(c) {
					return env.execScoped(br.body)
				}
			}
			if elseBody != nil {
				return env.execScoped(elseBody)
			}
			return nil, false, nil
		}, nil
	case tokIs(t, "while"):
		p.pos++
		cond, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		if err := p.expect("do"); err != nil {
			return nil, err
		}
		body, err := p.parseBlock()
		if err != nil {
			return nil, err
		}
		if err := p.expect("end"); err != nil {
			return nil, err
		}
		return func(env *scriptEnv) (any, bool, error) {
			for {
				if err := env.step(); err != nil {
					return nil, false, err
				}
				c, err := cond(env)
				if err != nil {
					return nil, false, err
				}
				if !scriptTruthy(c) {
					return nil, false, nil
				}
				v, ret, err := env.execScoped(body)
				if err == errBreak {
					return nil, false, nil
				}
				if ret || err != nil {
					return v, ret, err
				}
			}
		}, nil
	case tokIs(t, "repeat"):
		p.pos++
		body, err := p.parseBlock()
		if err != nil {
			return nil, err
		}
		if err := p.expect("until"); err != nil {
			return nil, err
		}
		cond, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		return func(env *scriptEnv) (any, bool, error) {
			for {
				if err := env.step(); err != nil {
					return nil, false, err
				}
				child := env.child()
				v, ret, err := child.execBlock(body)
				if err == errBreak {
					return nil, false, nil
				}
				if ret || err != nil {
					return v, ret, err
				}
				// until condition sees body locals (Lua semantics).
				c, err := cond(child)
				if err != nil {
					return nil, false, err
				}
				if scriptTruthy(c) {
					return nil, false, nil
				}
			}
		}, nil
	case tokIs(t, "for"):
		p.pos++
		name, ok := p.next()
		if !ok || name.kind != tokIdent {
			return nil, fmt.Errorf("expected loop variable after for")
		}
		if p.accept("=") {
			// numeric for
			startE, err := p.parseExpr()
			if err != nil {
				return nil, err
			}
			if err := p.expect(","); err != nil {
				return nil, err
			}
			endE, err := p.parseExpr()
			if err != nil {
				return nil, err
			}
			var stepE expr
			if p.accept(",") {
				stepE, err = p.parseExpr()
				if err != nil {
					return nil, err
				}
			}
			if err := p.expect("do"); err != nil {
				return nil, err
			}
			body, err := p.parseBlock()
			if err != nil {
				return nil, err
			}
			if err := p.expect("end"); err != nil {
				return nil, err
			}
			return func(env *scriptEnv) (any, bool, error) {
				sv, err := startE(env)
				if err != nil {
					return nil, false, err
				}
				ev, err := endE(env)
				if err != nil {
					return nil, false, err
				}
				start, ok1 := scriptNumber(sv)
				limit, ok2 := scriptNumber(ev)
				if !ok1 || !ok2 {
					return nil, false, luaErr("'for' initial/limit values must be numbers")
				}
				step := 1.0
				if stepE != nil {
					svv, err := stepE(env)
					if err != nil {
						return nil, false, err
					}
					var ok bool
					step, ok = scriptNumber(svv)
					if !ok || step == 0 {
						return nil, false, luaErr("'for' step must be a non-zero number")
					}
				}
				for i := start; step > 0 && i <= limit || step < 0 && i >= limit; i += step {
					if err := env.step(); err != nil {
						return nil, false, err
					}
					child := env.child()
					child.scope.vars[name.text] = i
					v, ret, err := child.execBlock(body)
					if err == errBreak {
						return nil, false, nil
					}
					if ret || err != nil {
						return v, ret, err
					}
				}
				return nil, false, nil
			}, nil
		}
		// generic for
		names := []string{name.text}
		for p.accept(",") {
			n, ok := p.next()
			if !ok || n.kind != tokIdent {
				return nil, fmt.Errorf("expected loop variable")
			}
			names = append(names, n.text)
		}
		if err := p.expect("in"); err != nil {
			return nil, err
		}
		exprs, err := p.parseExprList()
		if err != nil {
			return nil, err
		}
		if err := p.expect("do"); err != nil {
			return nil, err
		}
		body, err := p.parseBlock()
		if err != nil {
			return nil, err
		}
		if err := p.expect("end"); err != nil {
			return nil, err
		}
		return func(env *scriptEnv) (any, bool, error) {
			vals, err := evalExprList(env, exprs)
			if err != nil {
				return nil, false, err
			}
			if len(vals) == 0 {
				return nil, false, luaErr("attempt to iterate a nil value")
			}
			iter, state, control := vals[0], any(nil), any(nil)
			if len(vals) > 1 {
				state = vals[1]
			}
			if len(vals) > 2 {
				control = vals[2]
			}
			for {
				if err := env.step(); err != nil {
					return nil, false, err
				}
				v, err := callValue(env, iter, []any{state, control})
				if err != nil {
					return nil, false, err
				}
				var results []any
				if m, ok := v.(luaMulti); ok {
					results = m
				} else if v != nil {
					results = []any{v}
				}
				if len(results) == 0 || results[0] == nil {
					return nil, false, nil
				}
				control = results[0]
				child := env.child()
				for i, n := range names {
					if i < len(results) {
						child.scope.vars[n] = results[i]
					} else {
						child.scope.vars[n] = nil
					}
				}
				rv, ret, err := child.execBlock(body)
				if err == errBreak {
					return nil, false, nil
				}
				if ret || err != nil {
					return rv, ret, err
				}
			}
		}, nil
	default:
		// Assignment or expression statement.
		first, lv, err := p.parseSuffixed()
		if err != nil {
			return nil, err
		}
		if lv != nil && (p.peekIs("=") || p.peekIs(",")) {
			lvs := []*lvalue{lv}
			for p.accept(",") {
				_, lv2, err := p.parseSuffixed()
				if err != nil {
					return nil, err
				}
				if lv2 == nil {
					return nil, fmt.Errorf("cannot assign to this expression")
				}
				lvs = append(lvs, lv2)
			}
			if err := p.expect("="); err != nil {
				return nil, err
			}
			exprs, err := p.parseExprList()
			if err != nil {
				return nil, err
			}
			return func(env *scriptEnv) (any, bool, error) {
				vals, err := evalExprList(env, exprs)
				if err != nil {
					return nil, false, err
				}
				for i, l := range lvs {
					var v any
					if i < len(vals) {
						v = vals[i]
					}
					if err := l.set(env, v); err != nil {
						return nil, false, err
					}
				}
				return nil, false, nil
			}, nil
		}
		// Expression statement; may continue as a binary expression
		// only in invalid Lua, but accept and discard the value.
		e := first
		if nt, ok := p.peek(); ok && isBinaryOp(nt) {
			rest, err := p.parseBinaryRest(e, 0)
			if err != nil {
				return nil, err
			}
			e = rest
		}
		return func(env *scriptEnv) (any, bool, error) {
			_, err := e(env)
			return nil, false, err
		}, nil
	}
}

func isBinaryOp(t scriptTok) bool {
	if t.kind == tokString || t.kind == tokNumber {
		return false
	}
	switch t.text {
	case "or", "and", "==", "~=", "<", "<=", ">", ">=", "..",
		"+", "-", "*", "/", "%", "^":
		return true
	}
	return false
}

// ---- expressions (precedence climbing) ----

var binPrec = map[string][2]int{ // left, right precedence
	"or": {1, 1}, "and": {2, 2},
	"<": {3, 3}, ">": {3, 3}, "<=": {3, 3}, ">=": {3, 3},
	"~=": {3, 3}, "==": {3, 3},
	"..": {5, 4}, // right associative
	"+":  {6, 6}, "-": {6, 6},
	"*": {7, 7}, "/": {7, 7}, "%": {7, 7},
	"^": {10, 9}, // right associative, above unary (8)
}

func (p *scriptParser) parseExpr() (expr, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	return p.parseBinaryRest(left, 0)
}

func (p *scriptParser) parseBinaryRest(left expr, minPrec int) (expr, error) {
	for {
		t, ok := p.peek()
		if !ok || t.kind == tokString || t.kind == tokNumber {
			return left, nil
		}
		prec, isOp := binPrec[t.text]
		if !isOp || prec[0] <= minPrec {
			return left, nil
		}
		op := t.text
		p.pos++
		var right expr
		var err error
		if op == "^" {
			right, err = p.parseUnary()
		} else {
			right, err = p.parseUnary()
		}
		if err != nil {
			return nil, err
		}
		right, err = p.parseBinaryRest(right, prec[1])
		if err != nil {
			return nil, err
		}
		left = binaryExpr(op, left, right)
	}
}

func binaryExpr(op string, l, r expr) expr {
	return func(env *scriptEnv) (any, error) {
		lv, err := l(env)
		if err != nil {
			return nil, err
		}
		lv = unwrap(lv)
		if op == "and" {
			if !scriptTruthy(lv) {
				return lv, nil
			}
			rv, err := r(env)
			return unwrap(rv), err
		}
		if op == "or" {
			if scriptTruthy(lv) {
				return lv, nil
			}
			rv, err := r(env)
			return unwrap(rv), err
		}
		rv, err := r(env)
		if err != nil {
			return nil, err
		}
		rv = unwrap(rv)
		switch op {
		case "==", "~=", "<", "<=", ">", ">=":
			return luaCompare(env, op, lv, rv)
		case "..":
			return luaConcat(env, lv, rv)
		default:
			return luaArith(env, op, lv, rv)
		}
	}
}

var arithMeta = map[string]string{
	"+": "__add", "-": "__sub", "*": "__mul", "/": "__div",
	"%": "__mod", "^": "__pow",
}

func metamethodOf(v any, name string) any {
	if t, ok := unwrap(v).(*luaTable); ok {
		return t.metamethod(name)
	}
	return nil
}

func luaArith(env *scriptEnv, op string, a, b any) (any, error) {
	an, aok := scriptNumber(a)
	bn, bok := scriptNumber(b)
	if aok && bok {
		switch op {
		case "+":
			return an + bn, nil
		case "-":
			return an - bn, nil
		case "*":
			return an * bn, nil
		case "/":
			return an / bn, nil
		case "%":
			r := math.Mod(an, bn)
			if r != 0 && (r < 0) != (bn < 0) {
				r += bn
			}
			return r, nil
		case "^":
			return math.Pow(an, bn), nil
		}
	}
	mm := metamethodOf(a, arithMeta[op])
	if mm == nil {
		mm = metamethodOf(b, arithMeta[op])
	}
	if mm != nil {
		return callValue(env, mm, []any{a, b})
	}
	return nil, luaErr("attempt to perform arithmetic on a %s value", luaType(a))
}

func luaConcat(env *scriptEnv, a, b any) (any, error) {
	_, aStr := a.(string)
	_, aNum := a.(float64)
	_, bStr := b.(string)
	_, bNum := b.(float64)
	if (aStr || aNum) && (bStr || bNum) {
		return scriptToString(a) + scriptToString(b), nil
	}
	mm := metamethodOf(a, "__concat")
	if mm == nil {
		mm = metamethodOf(b, "__concat")
	}
	if mm != nil {
		return callValue(env, mm, []any{a, b})
	}
	return nil, luaErr("attempt to concatenate a %s value", luaType(a))
}

func luaCompare(env *scriptEnv, op string, a, b any) (any, error) {
	if op == "==" || op == "~=" {
		eq := luaEqual(a, b)
		if !eq {
			if mm := metamethodOf(a, "__eq"); mm != nil && metamethodOf(b, "__eq") != nil {
				v, err := callValue(env, mm, []any{a, b})
				if err != nil {
					return nil, err
				}
				eq = scriptTruthy(v)
			}
		}
		if op == "~=" {
			eq = !eq
		}
		return eq, nil
	}
	an, aok := scriptNumber(a)
	bn, bok := scriptNumber(b)
	// Numbers only compare with numbers (not numeric strings) in Lua,
	// but redis replies arrive as strings; keep the lenient subset
	// behaviour of comparing numeric strings numerically.
	_, aIsNum := a.(float64)
	_, bIsNum := b.(float64)
	if aok && bok && (aIsNum || bIsNum || true) {
		switch op {
		case "<":
			return an < bn, nil
		case "<=":
			return an <= bn, nil
		case ">":
			return an > bn, nil
		case ">=":
			return an >= bn, nil
		}
	}
	as, aok2 := a.(string)
	bs, bok2 := b.(string)
	if aok2 && bok2 {
		switch op {
		case "<":
			return as < bs, nil
		case "<=":
			return as <= bs, nil
		case ">":
			return as > bs, nil
		case ">=":
			return as >= bs, nil
		}
	}
	metaName := "__lt"
	if op == "<=" || op == ">=" {
		metaName = "__le"
	}
	if mm := metamethodOf(a, metaName); mm != nil && metamethodOf(b, metaName) != nil {
		if op == ">" || op == ">=" {
			return callValue(env, mm, []any{b, a})
		}
		return callValue(env, mm, []any{a, b})
	}
	return nil, luaErr("attempt to compare %s with %s", luaType(a), luaType(b))
}

func (p *scriptParser) parseUnary() (expr, error) {
	if p.accept("not") {
		e, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return func(env *scriptEnv) (any, error) {
			v, err := e(env)
			return !scriptTruthy(v), err
		}, nil
	}
	if p.accept("-") {
		e, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return func(env *scriptEnv) (any, error) {
			v, err := e(env)
			if err != nil {
				return nil, err
			}
			v = unwrap(v)
			if n, ok := scriptNumber(v); ok {
				return -n, nil
			}
			if mm := metamethodOf(v, "__unm"); mm != nil {
				return callValue(env, mm, []any{v, v})
			}
			return nil, luaErr("attempt to negate a %s value", luaType(v))
		}, nil
	}
	if p.accept("#") {
		e, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return func(env *scriptEnv) (any, error) {
			v, err := e(env)
			if err != nil {
				return nil, err
			}
			switch t := unwrap(v).(type) {
			case string:
				return float64(len(t)), nil
			case *luaTable:
				if mm := t.metamethod("__len"); mm != nil {
					return callValue(env, mm, []any{t})
				}
				return float64(t.length()), nil
			}
			return nil, luaErr("attempt to get length of a %s value", luaType(v))
		}, nil
	}
	e, _, err := p.parseSuffixed()
	return e, err
}

// parseSuffixed parses a primary plus index/call suffixes. The returned
// lvalue is non-nil when the expression is assignable.
func (p *scriptParser) parseSuffixed() (expr, *lvalue, error) {
	base, lv, err := p.parsePrimary()
	if err != nil {
		return nil, nil, err
	}
	for {
		switch {
		case p.accept("["):
			idx, err := p.parseExpr()
			if err != nil {
				return nil, nil, err
			}
			if err := p.expect("]"); err != nil {
				return nil, nil, err
			}
			b := base
			base = func(env *scriptEnv) (any, error) {
				bv, err := b(env)
				if err != nil {
					return nil, err
				}
				iv, err := idx(env)
				if err != nil {
					return nil, err
				}
				return indexValue(env, bv, unwrap(iv))
			}
			lv = &lvalue{set: func(env *scriptEnv, v any) error {
				bv, err := b(env)
				if err != nil {
					return err
				}
				iv, err := idx(env)
				if err != nil {
					return err
				}
				return setIndexValue(env, bv, unwrap(iv), v)
			}}
		case p.peekIs(".") && p.pos+1 < len(p.toks) && p.toks[p.pos+1].kind == tokIdent:
			p.pos++
			field := p.toks[p.pos].text
			p.pos++
			b := base
			base = func(env *scriptEnv) (any, error) {
				bv, err := b(env)
				if err != nil {
					return nil, err
				}
				return indexValue(env, bv, field)
			}
			lv = &lvalue{set: func(env *scriptEnv, v any) error {
				bv, err := b(env)
				if err != nil {
					return err
				}
				return setIndexValue(env, bv, field, v)
			}}
		case p.peekIs(":") && p.pos+1 < len(p.toks) && p.toks[p.pos+1].kind == tokIdent:
			// method call obj:name(args) == obj.name(obj, args)
			p.pos++
			field := p.toks[p.pos].text
			p.pos++
			args, err := p.parseCallArgs()
			if err != nil {
				return nil, nil, err
			}
			b := base
			base = func(env *scriptEnv) (any, error) {
				bv, err := b(env)
				if err != nil {
					return nil, err
				}
				fn, err := indexValue(env, bv, field)
				if err != nil {
					return nil, err
				}
				vals, err := evalExprList(env, args)
				if err != nil {
					return nil, err
				}
				return callValue(env, fn, append([]any{unwrap(bv)}, vals...))
			}
			lv = nil
		case p.peekIs("(") || p.peekIs("{") ||
			(func() bool { t, ok := p.peek(); return ok && t.kind == tokString })():
			args, err := p.parseCallArgs()
			if err != nil {
				return nil, nil, err
			}
			b := base
			base = func(env *scriptEnv) (any, error) {
				bv, err := b(env)
				if err != nil {
					return nil, err
				}
				vals, err := evalExprList(env, args)
				if err != nil {
					return nil, err
				}
				return callValue(env, bv, vals)
			}
			lv = nil
		default:
			return base, lv, nil
		}
	}
}

func indexValue(env *scriptEnv, v, k any) (any, error) {
	switch t := unwrap(v).(type) {
	case *luaTable:
		return t.index(env, k)
	case string:
		// string methods: s:upper() etc.
		if name, ok := k.(string); ok {
			if fn := luaStringLib().getField(name); fn != nil {
				return fn, nil
			}
		}
		return nil, nil
	}
	return nil, luaErr("attempt to index a %s value", luaType(v))
}

func setIndexValue(env *scriptEnv, v, k, val any) error {
	if t, ok := unwrap(v).(*luaTable); ok {
		return t.newIndex(env, k, val)
	}
	return luaErr("attempt to index a %s value", luaType(v))
}

func (p *scriptParser) parseCallArgs() ([]expr, error) {
	if t, ok := p.peek(); ok && t.kind == tokString {
		p.pos++
		v := t.text
		return []expr{func(env *scriptEnv) (any, error) { return v, nil }}, nil
	}
	if p.peekIs("{") {
		p.pos++
		e, err := p.parseTable()
		if err != nil {
			return nil, err
		}
		return []expr{e}, nil
	}
	if err := p.expect("("); err != nil {
		return nil, err
	}
	if p.accept(")") {
		return nil, nil
	}
	args, err := p.parseExprList()
	if err != nil {
		return nil, err
	}
	if err := p.expect(")"); err != nil {
		return nil, err
	}
	return args, nil
}

func (p *scriptParser) parsePrimary() (expr, *lvalue, error) {
	t, ok := p.next()
	if !ok {
		return nil, nil, fmt.Errorf("unexpected end of script")
	}
	switch {
	case t.kind == tokString:
		v := t.text
		return func(env *scriptEnv) (any, error) { return v, nil }, nil, nil
	case t.kind == tokNumber:
		n, err := parseLuaNumber(t.text)
		if err != nil {
			return nil, nil, fmt.Errorf("bad number '%s'", t.text)
		}
		return func(env *scriptEnv) (any, error) { return n, nil }, nil, nil
	case tokIs(t, "("):
		e, err := p.parseExpr()
		if err != nil {
			return nil, nil, err
		}
		if err := p.expect(")"); err != nil {
			return nil, nil, err
		}
		// Parenthesised value truncates multi-returns.
		return func(env *scriptEnv) (any, error) {
			v, err := e(env)
			return unwrap(v), err
		}, nil, nil
	case tokIs(t, "{"):
		e, err := p.parseTable()
		return e, nil, err
	case tokIs(t, "..."):
		return func(env *scriptEnv) (any, error) {
			return luaMulti(env.scope.findVarargs()), nil
		}, nil, nil
	case tokIs(t, "function"):
		params, vararg, body, err := p.parseFuncBody()
		if err != nil {
			return nil, nil, err
		}
		return makeFuncExpr(params, vararg, body), nil, nil
	case t.kind == tokIdent:
		switch t.text {
		case "nil":
			return func(env *scriptEnv) (any, error) { return nil, nil }, nil, nil
		case "true":
			return func(env *scriptEnv) (any, error) { return true, nil }, nil, nil
		case "false":
			return func(env *scriptEnv) (any, error) { return false, nil }, nil, nil
		}
		name := t.text
		e := func(env *scriptEnv) (any, error) {
			v, _ := env.scope.lookup(name)
			return v, nil
		}
		lv := &lvalue{set: func(env *scriptEnv, v any) error {
			env.scope.assign(name, v)
			return nil
		}}
		return e, lv, nil
	}
	return nil, nil, fmt.Errorf("unexpected token '%s'", t.text)
}

func parseLuaNumber(s string) (float64, error) {
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		n, err := strconv.ParseUint(s[2:], 16, 64)
		return float64(n), err
	}
	return strconv.ParseFloat(s, 64)
}

func (p *scriptParser) parseTable() (expr, error) {
	type field struct {
		key   expr // nil for array items
		value expr
	}
	var fields []field
	if p.accept("}") {
		return func(env *scriptEnv) (any, error) { return newLuaTable(), nil }, nil
	}
	for {
		switch {
		case p.accept("["):
			k, err := p.parseExpr()
			if err != nil {
				return nil, err
			}
			if err := p.expect("]"); err != nil {
				return nil, err
			}
			if err := p.expect("="); err != nil {
				return nil, err
			}
			v, err := p.parseExpr()
			if err != nil {
				return nil, err
			}
			fields = append(fields, field{k, v})
		default:
			if t, ok := p.peek(); ok && t.kind == tokIdent &&
				p.pos+1 < len(p.toks) && tokIs(p.toks[p.pos+1], "=") {
				name := t.text
				p.pos += 2
				v, err := p.parseExpr()
				if err != nil {
					return nil, err
				}
				k := func(env *scriptEnv) (any, error) { return name, nil }
				fields = append(fields, field{k, v})
			} else {
				v, err := p.parseExpr()
				if err != nil {
					return nil, err
				}
				fields = append(fields, field{nil, v})
			}
		}
		if p.accept("}") {
			break
		}
		if !p.accept(",") && !p.accept(";") {
			return nil, fmt.Errorf("expected ',' or '}' in table constructor")
		}
		if p.accept("}") {
			break
		}
	}
	return func(env *scriptEnv) (any, error) {
		t := newLuaTable()
		for _, f := range fields {
			if f.key == nil {
				// Last array item expands multi-returns.
				v, err := f.value(env)
				if err != nil {
					return nil, err
				}
				if m, ok := v.(luaMulti); ok {
					for _, e := range m {
						t.arr = append(t.arr, e)
					}
				} else {
					t.arr = append(t.arr, v)
				}
				continue
			}
			k, err := f.key(env)
			if err != nil {
				return nil, err
			}
			v, err := f.value(env)
			if err != nil {
				return nil, err
			}
			t.rawSet(unwrap(k), unwrap(v))
		}
		return t, nil
	}, nil
}
