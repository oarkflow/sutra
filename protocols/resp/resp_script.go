// Scripting: FUNCTION LOAD/FCALL (Go-registered Options.Functions and
// Lua library code), EVAL/EVAL_RO/EVALSHA, SCRIPT LOAD/EXISTS/FLUSH.
//
// The evaluator (resp_lua.go) is a documented Lua subset, not full Lua:
// functions and closures with upvalues, local/global scoping, multiple
// assignment/return values, varargs, numeric and generic for (pairs/
// ipairs/next), while/repeat/do, break, table constructors (array, hash
// and mixed), metatables (__index/__newindex/__add/__sub/__mul/__div/
// __mod/__pow/__unm/__concat/__len/__eq/__lt/__le/__tostring/__call),
// pcall/error/assert, string/table/math/cjson library subsets, and
// redis.call/pcall/log/status_reply/error_reply/sha1hex. FUNCTION LOAD
// compiles the whole library chunk, so local helpers captured by
// registered functions work. No coroutines, goto, loadstring, io/os
// (except os.time/clock), string.dump, or %b/%f patterns/backreferences
// in string patterns. Return conversion follows Redis Lua rules (nil
// and false -> nil bulk, true -> 1, integral numbers -> integer, other
// numbers -> bulk, tables -> arrays, {err=...} -> error reply,
// {ok=...} -> simple string). Scripts run under the caller's ACL user;
// EVAL_RO/FCALL_RO reject write-category redis.call commands. Step,
// loop, and call-depth caps apply.

package resp

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// Function is a Go function callable via FCALL. The returned value is
// converted like a script return (string, int/int64/float64, bool, nil,
// []any, map[string]any).
type Function func(keys []string, args []string) (any, error)

type loadedFunction struct {
	name    string
	library string
	body    string   // evaluator source (empty for Go functions)
	params  []string // parameter names from FUNCTION LOAD
	goFn    Function
	luaFn   *luaFunc // compiled closure from FUNCTION LOAD, when available
}

func (s *server) executeScript(cn *conn, w io.Writer, cmd string, args []string) {
	switch cmd {
	case "EVAL", "EVAL_RO", "EVALSHA":
		if len(args) < 3 {
			arity(w, cmd)
			return
		}
		script := args[1]
		if cmd == "EVALSHA" {
			body, ok := s.scriptCache[strings.ToLower(args[1])]
			if !ok {
				errCode(w, "NOSCRIPT", "No matching script. Please use EVAL.")
				return
			}
			script = body
		}
		keys, argv, ok := splitKeysArgs(w, args)
		if !ok {
			return
		}
		s.runScript(cn, w, script, keys, argv, cmd == "EVAL_RO", nil)
	case "FCALL", "FCALL_RO":
		if len(args) < 3 {
			arity(w, cmd)
			return
		}
		fn := s.functions[args[1]]
		if fn == nil {
			errReply(w, "Function not found")
			return
		}
		keys, argv, ok := splitKeysArgs(w, args)
		if !ok {
			return
		}
		if fn.goFn != nil {
			v, err := callGoFunction(fn.goFn, keys, argv)
			if err != nil {
				errReply(w, err.Error())
				return
			}
			writeScriptValue(w, v)
			return
		}
		if fn.luaFn != nil {
			s.callLuaFunction(cn, w, fn.luaFn, keys, argv, cmd == "FCALL_RO")
			return
		}
		s.runScript(cn, w, fn.body, keys, argv, cmd == "FCALL_RO", fn.params)
	case "SCRIPT":
		switch strings.ToUpper(args[1]) {
		case "LOAD":
			if len(args) != 3 {
				arity(w, "SCRIPT LOAD")
				return
			}
			sum := sha1.Sum([]byte(args[2]))
			sha := hex.EncodeToString(sum[:])
			s.scriptCache[sha] = args[2]
			bulk(w, sha)
		case "EXISTS":
			arrayHdr(w, len(args)-2)
			for _, sha := range args[2:] {
				if _, ok := s.scriptCache[strings.ToLower(sha)]; ok {
					intReply(w, 1)
				} else {
					intReply(w, 0)
				}
			}
		case "FLUSH":
			s.scriptCache = map[string]string{}
			simple(w, "OK")
		default:
			errReply(w, fmt.Sprintf("unknown subcommand '%s'. Try SCRIPT HELP.", args[1]))
		}
	case "FUNCTION":
		s.cmdFunction(cn, w, args)
	}
}

func splitKeysArgs(w io.Writer, args []string) (keys, argv []string, ok bool) {
	n, err := strconv.Atoi(args[2])
	if err != nil {
		errReply(w, "value is not an integer or out of range")
		return nil, nil, false
	}
	if n < 0 || 3+n > len(args) {
		errReply(w, "Number of keys can't be greater than number of args")
		return nil, nil, false
	}
	return args[3 : 3+n], args[3+n:], true
}

func callGoFunction(fn Function, keys, args []string) (v any, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("function panic: %v", r)
		}
	}()
	return fn(keys, args)
}

func (s *server) cmdFunction(cn *conn, w io.Writer, args []string) {
	sub := strings.ToUpper(args[1])
	switch sub {
	case "LOAD":
		i := 2
		replace := false
		if i < len(args) && strings.EqualFold(args[i], "REPLACE") {
			replace = true
			i++
		}
		if i >= len(args) {
			arity(w, "FUNCTION LOAD")
			return
		}
		code := args[i]
		library := "unnamed"
		for _, line := range strings.Split(code, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "#!") {
				for _, f := range strings.Fields(line) {
					if strings.HasPrefix(f, "name=") {
						library = strings.TrimPrefix(f, "name=")
					}
				}
			}
		}
		fns, err := parseFunctionLibrary(code, library)
		if err != nil {
			errReply(w, "Error registering functions: "+err.Error())
			return
		}
		for _, fn := range fns {
			if _, exists := s.functions[fn.name]; exists && !replace {
				errReply(w, "Function already exists")
				return
			}
		}
		// Compile the whole chunk so local helpers/closures work;
		// fall back to extracted bodies if compilation fails.
		if closures, err := compileFunctionLibrary(code); err == nil {
			for _, fn := range fns {
				if lf, ok := closures[fn.name]; ok {
					fn.luaFn = lf
				}
			}
		}
		for _, fn := range fns {
			s.functions[fn.name] = fn
		}
		bulk(w, library)
	case "LIST":
		pattern := "*"
		withCode := false
		for i := 2; i < len(args); i++ {
			switch strings.ToUpper(args[i]) {
			case "LIBRARYNAME":
				if i+1 < len(args) {
					pattern = args[i+1]
					i++
				}
			case "WITHCODE":
				withCode = true
			default:
				syntaxErr(w)
				return
			}
		}
		names := make([]string, 0, len(s.functions))
		for n, fn := range s.functions {
			if globMatch(pattern, fn.library) {
				names = append(names, n)
			}
		}
		sort.Strings(names)
		arrayHdr(w, len(names))
		for _, n := range names {
			fn := s.functions[n]
			fields := 6
			if withCode {
				fields = 8
			}
			arrayHdr(w, fields)
			bulk(w, "name")
			bulk(w, fn.name)
			bulk(w, "library")
			bulk(w, fn.library)
			bulk(w, "flags")
			arrayHdr(w, 0)
			if withCode {
				bulk(w, "code")
				if fn.goFn != nil {
					bulk(w, "<go-registered function>")
				} else {
					bulk(w, fn.body)
				}
			}
		}
	case "DELETE":
		if len(args) != 3 {
			arity(w, "FUNCTION DELETE")
			return
		}
		if _, ok := s.functions[args[2]]; !ok {
			errReply(w, "Function not found")
			return
		}
		delete(s.functions, args[2])
		simple(w, "OK")
	case "FLUSH":
		s.functions = map[string]*loadedFunction{}
		for name, fn := range s.opts.Functions {
			s.functions[name] = &loadedFunction{name: name, library: "go", goFn: fn}
		}
		simple(w, "OK")
	case "STATS":
		arrayHdr(w, 4)
		bulk(w, "running_script")
		io.WriteString(w, "*-1\r\n")
		bulk(w, "engines")
		arrayHdr(w, 2)
		bulk(w, "LUA")
		arrayHdr(w, 4)
		bulk(w, "libraries_count")
		intReply(w, int64(len(s.functions)))
		bulk(w, "functions_count")
		intReply(w, int64(len(s.functions)))
	default:
		errReply(w, fmt.Sprintf("unknown subcommand '%s'. Try FUNCTION HELP.", args[1]))
	}
}

// parseFunctionLibrary extracts register_function definitions.
func parseFunctionLibrary(code, library string) ([]*loadedFunction, error) {
	toks, err := lexScript(code)
	if err != nil {
		return nil, err
	}
	var out []*loadedFunction
	for i := 0; i < len(toks); i++ {
		if toks[i].kind != tokIdent || toks[i].text != "register_function" {
			continue
		}
		// First string literal after register_function is the name;
		// first `function` keyword starts the body.
		name := ""
		j := i + 1
		for ; j < len(toks) && !(toks[j].kind == tokIdent && toks[j].text == "function"); j++ {
			if toks[j].kind == tokString && name == "" {
				name = toks[j].text
			}
		}
		if name == "" || j >= len(toks) {
			return nil, fmt.Errorf("malformed register_function")
		}
		// function '(' params ')'
		j++
		if j >= len(toks) || toks[j].text != "(" {
			return nil, fmt.Errorf("malformed function definition")
		}
		j++
		var params []string
		for ; j < len(toks) && toks[j].text != ")"; j++ {
			if toks[j].kind == tokIdent {
				params = append(params, toks[j].text)
			}
		}
		if j >= len(toks) {
			return nil, fmt.Errorf("malformed function parameters")
		}
		j++ // past ')'
		bodyStart := toks[j].pos
		depth := 1
		pendingDo := 0 // do belonging to while/for, not a standalone block
		endPos := -1
		for ; j < len(toks); j++ {
			if toks[j].kind != tokIdent {
				continue
			}
			switch toks[j].text {
			case "function", "if", "repeat":
				depth++
			case "while", "for":
				depth++
				pendingDo++
			case "do":
				if pendingDo > 0 {
					pendingDo--
				} else {
					depth++
				}
			case "until":
				depth--
			case "end":
				depth--
				if depth == 0 {
					endPos = toks[j].pos
					j = len(toks)
				}
			}
			if endPos >= 0 {
				break
			}
		}
		if endPos < 0 {
			return nil, fmt.Errorf("unterminated function body")
		}
		out = append(out, &loadedFunction{
			name: name, library: library,
			body: code[bodyStart:endPos], params: params})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no redis.register_function call found (subset parser)")
	}
	return out, nil
}
