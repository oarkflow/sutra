package resp

// ACL users: Options.Users and runtime ACL SETUSER.
//
// Rule syntax subset (space-separated in ACL SETUSER, or ACLUser.Rules):
// on/off, nopass, >password, resetpass, reset, allkeys, ~pattern,
// resetkeys, allcommands, nocommands, +command, -command, @category,
// +@category, -@category, +cmd|subcommand (for ACL/CLUSTER/XGROUP/
// FUNCTION/CLIENT/SCRIPT subcommands), channel patterns &pattern,
// allchannels, resetchannels, and selectors: parenthesised rule groups
// such as "(~cache:* +get &news:*)" plus clearselectors. A command is
// allowed when the root selector or any one selector allows the
// command, every key, and every channel (SUBSCRIBE/PUBLISH channels
// glob-match &patterns; PSUBSCRIBE requires an identical &pattern or
// allchannels). Fresh users have no channel access until &pattern or
// allchannels is granted (Redis semantics); the default user has
// allchannels. Categories: read, write, admin, dangerous, connection,
// pubsub, transaction, keyspace, string, hash, list, set, sortedset,
// stream, scripting, cluster, slow, fast, blocking.
// Limits: no password hashing rules (#hash), one password per user,
// selectors cannot hold on/off/password rules.

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// ACLUser defines one ACL user for Options.Users.
type ACLUser struct {
	// Password is shorthand for a >password rule; empty with no Rules
	// password means nopass.
	Password string
	// Rules are ACL rules as in ACL SETUSER (e.g. "+@read", "~user:*").
	// A user with no command rules gets nocommands; no key rules gets
	// no key access (Redis defaults for a fresh user).
	Rules []string
	// Disabled creates the user in the off state.
	Disabled bool
}

// aclSelector is one permission set: commands + key patterns + channel
// patterns. The root selector is embedded in aclUser; additional
// selectors come from "(...)" rule groups.
type aclSelector struct {
	allCmds      bool
	allowed      map[string]bool // command or cmd|sub, lowercase
	denied       map[string]bool
	allKeys      bool
	patterns     []string
	allChannels  bool
	chanPatterns []string
}

func newACLSelector() *aclSelector {
	return &aclSelector{allowed: map[string]bool{}, denied: map[string]bool{}}
}

func (sel *aclSelector) clone() *aclSelector {
	cp := *sel
	cp.allowed = map[string]bool{}
	for k, v := range sel.allowed {
		cp.allowed[k] = v
	}
	cp.denied = map[string]bool{}
	for k, v := range sel.denied {
		cp.denied[k] = v
	}
	cp.patterns = append([]string(nil), sel.patterns...)
	cp.chanPatterns = append([]string(nil), sel.chanPatterns...)
	return &cp
}

type aclUser struct {
	name    string
	pass    string
	nopass  bool
	enabled bool
	aclSelector
	selectors []*aclSelector
}

func newACLUser(name string) *aclUser {
	return &aclUser{name: name, aclSelector: *newACLSelector()}
}

func (u *aclUser) clone() *aclUser {
	cp := *u
	cp.aclSelector = *u.aclSelector.clone()
	cp.selectors = nil
	for _, sel := range u.selectors {
		cp.selectors = append(cp.selectors, sel.clone())
	}
	return &cp
}

// allSelectors returns root + additional selectors.
func (u *aclUser) allSelectors() []*aclSelector {
	out := make([]*aclSelector, 0, len(u.selectors)+1)
	out = append(out, &u.aclSelector)
	return append(out, u.selectors...)
}

var commandCategories = map[string][]string{
	"PING": {"connection", "fast"}, "ECHO": {"connection", "fast"},
	"AUTH": {"connection", "fast"}, "SELECT": {"connection", "fast"},
	"HELLO": {"connection", "fast"}, "QUIT": {"connection", "fast"},
	"RESET": {"connection", "fast"}, "CLIENT": {"connection", "admin", "slow"},
	"COMMAND": {"connection", "slow"}, "INFO": {"admin", "slow", "dangerous"},
	"TIME": {"read", "fast"}, "DBSIZE": {"keyspace", "read", "fast"},
	"KEYS": {"keyspace", "read", "slow", "dangerous"},
	"SCAN": {"keyspace", "read", "slow"}, "TYPE": {"keyspace", "read", "fast"},
	"FLUSHDB":  {"keyspace", "write", "slow", "dangerous"},
	"FLUSHALL": {"keyspace", "write", "slow", "dangerous"},
	"DEL":      {"keyspace", "write", "slow"}, "EXISTS": {"keyspace", "read", "fast"},
	"EXPIRE": {"keyspace", "write", "fast"}, "PEXPIRE": {"keyspace", "write", "fast"},
	"EXPIREAT": {"keyspace", "write", "fast"}, "PEXPIREAT": {"keyspace", "write", "fast"},
	"TTL": {"keyspace", "read", "fast"}, "PTTL": {"keyspace", "read", "fast"},
	"PERSIST": {"keyspace", "write", "fast"},
	"SET":     {"string", "write", "slow"}, "GET": {"string", "read", "fast"},
	"SETNX": {"string", "write", "fast"}, "SETEX": {"string", "write", "slow"},
	"PSETEX": {"string", "write", "slow"}, "INCR": {"string", "write", "fast"},
	"DECR": {"string", "write", "fast"}, "INCRBY": {"string", "write", "fast"},
	"DECRBY": {"string", "write", "fast"}, "INCRBYFLOAT": {"string", "write", "fast"},
	"APPEND": {"string", "write", "fast"}, "STRLEN": {"string", "read", "fast"},
	"SUBSCRIBE": {"pubsub", "slow"}, "PSUBSCRIBE": {"pubsub", "slow"},
	"UNSUBSCRIBE": {"pubsub", "slow"}, "PUNSUBSCRIBE": {"pubsub", "slow"},
	"PUBLISH": {"pubsub", "fast"},
	"MULTI":   {"transaction", "fast"}, "EXEC": {"transaction", "slow"},
	"DISCARD": {"transaction", "fast"}, "WATCH": {"transaction", "fast"},
	"UNWATCH": {"transaction", "fast"},
	"ACL":     {"admin", "slow", "dangerous"}, "CLUSTER": {"admin", "slow", "dangerous", "cluster"},
	"EVAL": {"scripting", "slow"}, "EVAL_RO": {"scripting", "slow"},
	"EVALSHA": {"scripting", "slow"}, "SCRIPT": {"scripting", "slow"},
	"FUNCTION": {"scripting", "slow"}, "FCALL": {"scripting", "slow"},
	"FCALL_RO": {"scripting", "slow"},
	"XADD":     {"stream", "write", "fast"}, "XLEN": {"stream", "read", "fast"},
	"XRANGE": {"stream", "read", "slow"}, "XREVRANGE": {"stream", "read", "slow"},
	"XREAD":      {"stream", "read", "slow", "blocking"},
	"XREADGROUP": {"stream", "write", "slow", "blocking"},
	"XGROUP":     {"stream", "write", "slow"}, "XACK": {"stream", "write", "fast"},
	"XPENDING": {"stream", "read", "slow"}, "XDEL": {"stream", "write", "fast"},
	"XTRIM": {"stream", "write", "slow"}, "XINFO": {"stream", "read", "slow"},
	"XAUTOCLAIM": {"stream", "write", "slow"}, "XCLAIM": {"stream", "write", "slow"},
	"XSETID": {"stream", "write", "fast"},
	"ASKING": {"cluster", "fast"}, "SAVE": {"admin", "slow", "dangerous"},
	"BGSAVE": {"admin", "slow", "dangerous"}, "LASTSAVE": {"admin", "fast", "dangerous"},
	"BGREWRITEAOF": {"admin", "slow", "dangerous"},
	"REPLICAOF":    {"admin", "slow", "dangerous"}, "SLAVEOF": {"admin", "slow", "dangerous"},
	"PSYNC": {"admin", "dangerous"}, "REPLCONF": {"admin", "slow", "dangerous"},
	"WAIT": {"blocking", "slow"}, "ROLE": {"admin", "slow", "dangerous"},
}

func init() {
	for _, c := range []string{"HSET", "HDEL"} {
		commandCategories[c] = []string{"hash", "write", "fast"}
	}
	for _, c := range []string{"HGET", "HGETALL", "HMGET", "HKEYS", "HVALS", "HEXISTS", "HLEN"} {
		commandCategories[c] = []string{"hash", "read", "fast"}
	}
	for _, c := range []string{"LPUSH", "RPUSH", "LPOP", "RPOP"} {
		commandCategories[c] = []string{"list", "write", "fast"}
	}
	for _, c := range []string{"LRANGE", "LLEN", "LINDEX"} {
		commandCategories[c] = []string{"list", "read", "fast"}
	}
	for _, c := range []string{"SADD", "SREM"} {
		commandCategories[c] = []string{"set", "write", "fast"}
	}
	for _, c := range []string{"SMEMBERS", "SISMEMBER", "SCARD"} {
		commandCategories[c] = []string{"set", "read", "fast"}
	}
	for _, c := range []string{"ZADD", "ZREM"} {
		commandCategories[c] = []string{"sortedset", "write", "fast"}
	}
	for _, c := range []string{"ZRANGE", "ZSCORE", "ZCARD"} {
		commandCategories[c] = []string{"sortedset", "read", "fast"}
	}
}

func categoryCommands(cat string) []string {
	var out []string
	for cmd, cats := range commandCategories {
		for _, c := range cats {
			if c == cat {
				out = append(out, strings.ToLower(cmd))
			}
		}
	}
	sort.Strings(out)
	return out
}

// applyRule applies one ACL rule (or one "(...)" selector); returns
// error for unknown rules.
func (u *aclUser) applyRule(rule string) error {
	return u.applyRules([]string{rule})
}

// applyRules applies a rule list, handling selector groups that span
// several tokens: "(~cache:*" "+get" "&news:*)" as well as the single
// token form "(~cache:* +get)".
func (u *aclUser) applyRules(rules []string) error {
	for i := 0; i < len(rules); i++ {
		rule := rules[i]
		if strings.HasPrefix(rule, "(") {
			var inner []string
			rest := strings.TrimPrefix(rule, "(")
			for {
				if strings.HasSuffix(rest, ")") {
					inner = append(inner, strings.Fields(strings.TrimSuffix(rest, ")"))...)
					break
				}
				inner = append(inner, strings.Fields(rest)...)
				i++
				if i >= len(rules) {
					return fmt.Errorf("unterminated selector")
				}
				rest = rules[i]
			}
			sel := newACLSelector()
			for _, r := range inner {
				if err := u.applyRuleTo(sel, r, false); err != nil {
					return err
				}
			}
			u.selectors = append(u.selectors, sel)
			continue
		}
		if err := u.applyRuleTo(&u.aclSelector, rule, true); err != nil {
			return err
		}
	}
	return nil
}

// applyRuleTo applies one rule to a selector. root=false rejects
// user-level rules (on/off/password/clearselectors).
func (u *aclUser) applyRuleTo(sel *aclSelector, rule string, root bool) error {
	switch {
	case rule == "on" || rule == "off" || rule == "nopass" ||
		rule == "resetpass" || strings.HasPrefix(rule, ">") ||
		rule == "clearselectors":
		if !root {
			return fmt.Errorf("rule '%s' is not allowed in a selector", rule)
		}
		switch {
		case rule == "on":
			u.enabled = true
		case rule == "off":
			u.enabled = false
		case rule == "nopass":
			u.nopass, u.pass = true, ""
		case rule == "resetpass":
			u.nopass, u.pass = false, ""
		case rule == "clearselectors":
			u.selectors = nil
		default: // >password
			u.pass, u.nopass = rule[1:], false
		}
	case rule == "reset":
		if root {
			*u = *newACLUser(u.name)
		} else {
			*sel = *newACLSelector()
		}
	case rule == "allkeys":
		sel.allKeys, sel.patterns = true, nil
	case rule == "resetkeys":
		sel.allKeys, sel.patterns = false, nil
	case strings.HasPrefix(rule, "~"):
		if rule == "~*" {
			sel.allKeys, sel.patterns = true, nil
		} else {
			sel.patterns = append(sel.patterns, rule[1:])
		}
	case rule == "allchannels":
		sel.allChannels, sel.chanPatterns = true, nil
	case rule == "resetchannels":
		sel.allChannels, sel.chanPatterns = false, nil
	case strings.HasPrefix(rule, "&"):
		if rule == "&*" {
			sel.allChannels, sel.chanPatterns = true, nil
		} else {
			sel.chanPatterns = append(sel.chanPatterns, rule[1:])
		}
	case rule == "allcommands":
		sel.allCmds, sel.allowed, sel.denied = true, map[string]bool{}, map[string]bool{}
	case rule == "nocommands":
		sel.allCmds, sel.allowed, sel.denied = false, map[string]bool{}, map[string]bool{}
	case strings.HasPrefix(rule, "+@") || strings.HasPrefix(rule, "@"):
		cat := strings.TrimPrefix(strings.TrimPrefix(rule, "+"), "@")
		cmds := categoryCommands(cat)
		if len(cmds) == 0 {
			return fmt.Errorf("unknown category or command '%s'", rule)
		}
		for _, c := range cmds {
			sel.allowed[c] = true
			delete(sel.denied, c)
		}
	case strings.HasPrefix(rule, "-@"):
		cmds := categoryCommands(rule[2:])
		if len(cmds) == 0 {
			return fmt.Errorf("unknown category or command '%s'", rule)
		}
		for _, c := range cmds {
			sel.denied[c] = true
			delete(sel.allowed, c)
		}
		sel.allCmds = false
	case strings.HasPrefix(rule, "+"):
		c := strings.ToLower(rule[1:])
		if _, ok := arityTable[strings.ToUpper(strings.Split(c, "|")[0])]; !ok {
			return fmt.Errorf("unknown command '%s'", rule[1:])
		}
		sel.allowed[c] = true
		delete(sel.denied, c)
	case strings.HasPrefix(rule, "-"):
		c := strings.ToLower(rule[1:])
		if _, ok := arityTable[strings.ToUpper(strings.Split(c, "|")[0])]; !ok {
			return fmt.Errorf("unknown command '%s'", rule[1:])
		}
		sel.denied[c] = true
		delete(sel.allowed, c)
		sel.allCmds = false
	default:
		return fmt.Errorf("unknown rule '%s'", rule)
	}
	return nil
}

func (s *server) initUsers() {
	s.users = map[string]*aclUser{}
	def := newACLUser("default")
	def.enabled, def.allCmds, def.allKeys, def.allChannels = true, true, true, true
	if s.opts.Password != "" {
		def.pass = s.opts.Password
	} else {
		def.nopass = true
	}
	s.users["default"] = def
	for name, cfg := range s.opts.Users {
		u := newACLUser(name)
		u.enabled = !cfg.Disabled
		if cfg.Password != "" {
			u.pass = cfg.Password
		}
		u.applyRules(cfg.Rules) // invalid rules in Options are ignored
		if cfg.Password != "" {
			u.pass, u.nopass = cfg.Password, false
		}
		if cfg.Disabled {
			u.enabled = false
		}
		s.users[name] = u
	}
	if len(s.opts.Users) > 0 && s.opts.Password == "" {
		if _, ok := s.opts.Users["default"]; !ok {
			// Named users configured: default must not be open.
			s.users["default"].enabled = false
			s.users["default"].nopass = false
		}
	}
}

func (s *server) authenticate(user, pass string) bool {
	u := s.users[user]
	if u == nil || !u.enabled {
		return false
	}
	if u.nopass {
		return true
	}
	return u.pass != "" && pass == u.pass
}

func (sel *aclSelector) canRun(cmd string, args []string) bool {
	lc := strings.ToLower(cmd)
	sub := ""
	if len(args) > 1 {
		sub = lc + "|" + strings.ToLower(args[1])
	}
	if sel.denied[lc] || (sub != "" && sel.denied[sub]) {
		return false
	}
	if sel.allCmds || sel.allowed[lc] || (sub != "" && sel.allowed[sub]) {
		return true
	}
	return false
}

func (sel *aclSelector) canAccessKey(key string) bool {
	if sel.allKeys {
		return true
	}
	for _, p := range sel.patterns {
		if globMatch(p, key) {
			return true
		}
	}
	return false
}

// canAccessChannel checks a SUBSCRIBE/PUBLISH channel name (glob match
// against &patterns) or a PSUBSCRIBE pattern (must be identical to an
// allowed &pattern, or allchannels).
func (sel *aclSelector) canAccessChannel(name string, isPattern bool) bool {
	if sel.allChannels {
		return true
	}
	for _, p := range sel.chanPatterns {
		if isPattern {
			if p == name {
				return true
			}
		} else if globMatch(p, name) {
			return true
		}
	}
	return false
}

// commandKeys extracts the keys a command touches (for ACL/cluster checks).
func commandKeys(cmd string, args []string) []string {
	switch cmd {
	case "PING", "ECHO", "QUIT", "RESET", "AUTH", "SELECT", "HELLO", "COMMAND",
		"CLIENT", "INFO", "TIME", "DBSIZE", "FLUSHDB", "FLUSHALL", "MULTI",
		"EXEC", "DISCARD", "UNWATCH", "SUBSCRIBE", "PSUBSCRIBE",
		"UNSUBSCRIBE", "PUNSUBSCRIBE", "PUBLISH", "ACL", "CLUSTER",
		"SCRIPT", "FUNCTION", "ASKING", "SAVE", "BGSAVE", "LASTSAVE",
		"BGREWRITEAOF", "REPLICAOF", "SLAVEOF", "PSYNC", "REPLCONF",
		"WAIT", "ROLE":
		return nil
	case "DEL", "EXISTS", "WATCH":
		return args[1:]
	case "KEYS":
		return nil // pattern handled specially in aclCheck
	case "SCAN":
		return nil
	case "EVAL", "EVAL_RO", "EVALSHA", "FCALL", "FCALL_RO":
		if len(args) < 3 {
			return nil
		}
		n, err := strconv.Atoi(args[2])
		if err != nil || n < 0 || 3+n > len(args) {
			return nil
		}
		return args[3 : 3+n]
	case "XREAD", "XREADGROUP":
		for i, a := range args {
			if strings.EqualFold(a, "STREAMS") {
				rest := args[i+1:]
				return rest[:len(rest)/2]
			}
		}
		return nil
	default:
		if len(args) > 1 {
			return args[1:2]
		}
		return nil
	}
}

// aclCheck returns a NOPERM message, or "" when allowed. The root
// selector or any single additional selector must allow the command,
// all keys, and all channels together.
func (s *server) aclCheck(cn *conn, cmd string, args []string) string {
	if cn.fromMaster {
		return "" // replication stream is trusted
	}
	switch cmd {
	case "AUTH", "QUIT", "HELLO", "RESET", "UNSUBSCRIBE", "PUNSUBSCRIBE":
		return "" // unsubscribing never needs permission
	case "ACL":
		if len(args) > 1 && strings.EqualFold(args[1], "WHOAMI") {
			return "" // any authenticated user may ask who they are
		}
	}
	u := s.users[cn.user]
	if u == nil {
		return fmt.Sprintf("this user has no permissions to run the '%s' command", strings.ToLower(cmd))
	}
	type channelReq struct {
		name      string
		isPattern bool
	}
	var channels []channelReq
	switch cmd {
	case "SUBSCRIBE":
		for _, ch := range args[1:] {
			channels = append(channels, channelReq{ch, false})
		}
	case "PSUBSCRIBE":
		for _, ch := range args[1:] {
			channels = append(channels, channelReq{ch, true})
		}
	case "PUBLISH":
		if len(args) > 1 {
			channels = append(channels, channelReq{args[1], false})
		}
	}
	sawCmd, sawKeys := false, false
	for _, sel := range u.allSelectors() {
		if !sel.canRun(cmd, args) {
			continue
		}
		sawCmd = true
		if !sel.keysOK(cmd, args) {
			continue
		}
		sawKeys = true
		ok := true
		for _, ch := range channels {
			if !sel.canAccessChannel(ch.name, ch.isPattern) {
				ok = false
				break
			}
		}
		if ok {
			return ""
		}
	}
	switch {
	case !sawCmd:
		return fmt.Sprintf("this user has no permissions to run the '%s' command", strings.ToLower(cmd))
	case !sawKeys:
		return "this user has no permissions to access one of the keys used as arguments"
	default:
		return "this user has no permissions to access one of the channels used as arguments"
	}
}

// keysOK checks key patterns for one selector, including the KEYS/SCAN
// pattern-coverage rules.
func (sel *aclSelector) keysOK(cmd string, args []string) bool {
	if cmd == "KEYS" && len(args) > 1 && !sel.allKeys {
		pat := args[1]
		ok := false
		for _, p := range sel.patterns {
			if p == "*" || p == pat || (!strings.ContainsAny(pat, "*?[\\") && globMatch(p, pat)) {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	if cmd == "SCAN" && !sel.allKeys {
		// SCAN without a MATCH inside the selector's patterns could
		// leak other keys; require an explicit matching MATCH.
		ok := false
		for i := 2; i+1 < len(args); i++ {
			if strings.EqualFold(args[i], "MATCH") {
				for _, p := range sel.patterns {
					if p == "*" || p == args[i+1] {
						ok = true
					}
				}
			}
		}
		if !ok {
			return false
		}
	}
	for _, k := range commandKeys(cmd, args) {
		if !sel.canAccessKey(k) {
			return false
		}
	}
	return true
}

// describeSelector renders one selector's key/channel/command rules.
func describeSelector(sel *aclSelector) string {
	var b strings.Builder
	if sel.allKeys {
		b.WriteString(" ~*")
	}
	for _, p := range sel.patterns {
		b.WriteString(" ~" + p)
	}
	if sel.allChannels {
		b.WriteString(" &*")
	}
	for _, p := range sel.chanPatterns {
		b.WriteString(" &" + p)
	}
	if sel.allCmds {
		b.WriteString(" +@all")
	} else {
		var cmds []string
		for c := range sel.allowed {
			cmds = append(cmds, "+"+c)
		}
		for c := range sel.denied {
			cmds = append(cmds, "-"+c)
		}
		sort.Strings(cmds)
		for _, c := range cmds {
			b.WriteString(" " + c)
		}
	}
	return b.String()
}

func (u *aclUser) describe() string {
	var b strings.Builder
	b.WriteString("user " + u.name)
	if u.enabled {
		b.WriteString(" on")
	} else {
		b.WriteString(" off")
	}
	if u.nopass {
		b.WriteString(" nopass")
	} else if u.pass != "" {
		b.WriteString(" >********")
	}
	b.WriteString(describeSelector(&u.aclSelector))
	for _, sel := range u.selectors {
		b.WriteString(" (" + strings.TrimSpace(describeSelector(sel)) + ")")
	}
	return b.String()
}

func (s *server) cmdACL(cn *conn, w io.Writer, args []string) {
	sub := strings.ToUpper(args[1])
	switch sub {
	case "WHOAMI":
		bulk(w, cn.user)
	case "LIST":
		names := make([]string, 0, len(s.users))
		for n := range s.users {
			names = append(names, n)
		}
		sort.Strings(names)
		arrayHdr(w, len(names))
		for _, n := range names {
			bulk(w, s.users[n].describe())
		}
	case "USERS":
		names := make([]string, 0, len(s.users))
		for n := range s.users {
			names = append(names, n)
		}
		sort.Strings(names)
		arrayHdr(w, len(names))
		for _, n := range names {
			u := s.users[n]
			// Flat key/value array (RESP2 form of the Redis map).
			var fields []any
			add := func(k string, v any) { fields = append(fields, k, v) }
			add("flags", strList(func() []string {
				f := []string{}
				if u.enabled {
					f = append(f, "on")
				} else {
					f = append(f, "off")
				}
				if u.nopass {
					f = append(f, "nopass")
				}
				if u.allKeys {
					f = append(f, "allkeys")
				}
				if u.allCmds {
					f = append(f, "allcommands")
				}
				if u.allChannels {
					f = append(f, "allchannels")
				}
				return f
			}()))
			add("passwords", strList(nil))
			add("commands", u.describeCommands())
			keys := ""
			if u.allKeys {
				keys = "~*"
			} else {
				var ps []string
				for _, p := range u.patterns {
					ps = append(ps, "~"+p)
				}
				keys = strings.Join(ps, " ")
			}
			add("keys", keys)
			channels := ""
			if u.allChannels {
				channels = "&*"
			} else {
				var ps []string
				for _, p := range u.chanPatterns {
					ps = append(ps, "&"+p)
				}
				channels = strings.Join(ps, " ")
			}
			add("channels", channels)
			var sels []string
			for _, sel := range u.selectors {
				sels = append(sels, "("+strings.TrimSpace(describeSelector(sel))+")")
			}
			add("selectors", strList(sels))
			arrayHdr(w, len(fields))
			for _, f := range fields {
				switch v := f.(type) {
				case string:
					bulk(w, v)
				case []string:
					arrayHdr(w, len(v))
					for _, x := range v {
						bulk(w, x)
					}
				}
			}
		}
	case "CAT":
		if len(args) == 2 {
			seen := map[string]bool{}
			var cats []string
			for _, cs := range commandCategories {
				for _, c := range cs {
					if !seen[c] {
						seen[c] = true
						cats = append(cats, c)
					}
				}
			}
			sort.Strings(cats)
			arrayHdr(w, len(cats))
			for _, c := range cats {
				bulk(w, c)
			}
			return
		}
		cmds := categoryCommands(strings.ToLower(args[2]))
		if len(cmds) == 0 {
			errReply(w, fmt.Sprintf("Unknown category '%s'", args[2]))
			return
		}
		arrayHdr(w, len(cmds))
		for _, c := range cmds {
			bulk(w, c)
		}
	case "SETUSER":
		if len(args) < 3 {
			arity(w, "ACL SETUSER")
			return
		}
		u := s.users[args[2]]
		fresh := false
		if u == nil {
			u = newACLUser(args[2])
			fresh = true
		}
		// Apply to a copy so a bad rule leaves the user unchanged.
		cp := u.clone()
		if err := cp.applyRules(args[3:]); err != nil {
			errReply(w, "Error in ACL SETUSER modifier: "+err.Error())
			return
		}
		_ = fresh
		s.users[args[2]] = cp
		simple(w, "OK")
	case "DELUSER":
		n := int64(0)
		for _, name := range args[2:] {
			if name == "default" {
				continue
			}
			if _, ok := s.users[name]; ok {
				delete(s.users, name)
				n++
			}
		}
		intReply(w, n)
	case "GETUSER":
		if len(args) < 3 {
			arity(w, "ACL GETUSER")
			return
		}
		u := s.users[args[2]]
		if u == nil {
			io.WriteString(w, "*-1\r\n")
			return
		}
		bulk(w, u.describe())
	case "HELP":
		arrayHdr(w, 1)
		bulk(w, "ACL <subcommand> ... WHOAMI, LIST, USERS, CAT, SETUSER, DELUSER, GETUSER")
	default:
		errReply(w, fmt.Sprintf("unknown subcommand '%s'. Try ACL HELP.", args[1]))
	}
}

func strList(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func (u *aclUser) describeCommands() string {
	if u.allCmds {
		return "+@all"
	}
	var cmds []string
	for c := range u.allowed {
		cmds = append(cmds, "+"+c)
	}
	for c := range u.denied {
		cmds = append(cmds, "-"+c)
	}
	sort.Strings(cmds)
	return strings.Join(cmds, " ")
}
