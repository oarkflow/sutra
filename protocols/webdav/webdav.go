// Package webdav implements a WebDAV class 1+2 subset server over
// net/http: PROPFIND (207), GET, HEAD, PUT, DELETE, MKCOL, OPTIONS,
// LOCK/UNLOCK (exclusive and shared write locks), PROPPATCH (custom
// properties), COPY/MOVE. Locking: exclusive locks conflict with any
// covering lock, shared locks coexist with other shared locks but
// conflict with exclusive (and vice versa); depth 0/infinity, Timeout
// Second-N/Infinite (capped at 1h). The If header is evaluated with the
// RFC 4918 grammar (tagged/untagged lists, Not, lock-token and
// entity-tag conditions; see ifheader.go): a false If is 412, modifying
// a locked resource without submitting a satisfying token is 423.
// LOCK refresh via empty-body LOCK with If token. PROPFIND reports
// lockdiscovery (all activelocks) and supportedlock (exclusive+shared).
// Locking a nonexistent path stores the lock without creating a
// lock-null resource. PROPFIND returns allprop (custom props included);
// propname/prop selection in the request body is ignored.
// DeltaV subset (deltav.go): VERSION-CONTROL/CHECKOUT/CHECKIN/
// UNCHECKOUT/REPORT version-tree, version-history resources under
// /__version_history__/, checked-in resources are immutable unless
// Options.AutoVersion (PUT then auto check-out/in). No workspaces,
// activities, labels, baselines, or version-controlled collections.
package webdav

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

const Definition = `protocol webdav {
  bearer http1 | http2
  map PROPFIND -> file.stat
  map PUT -> file.write
  map MKCOL -> file.mkdir
  compliance { unknown_fields: preserve }
}`

type Options struct {
	MaxBody int64
	// AutoVersion: PUT to a checked-in version-controlled resource
	// automatically checks it out and back in as a new version
	// (DeltaV auto-version), instead of 403.
	AutoVersion bool
}

type entry struct {
	data  []byte
	isDir bool
	mod   time.Time
	props map[string]customProp // key: namespace + "|" + local
	// DeltaV state (deltav.go)
	versioned  bool
	checkedOut bool
	versions   []davVersion
}

type customProp struct {
	ns    string
	local string
	value string
}

type davLock struct {
	token  string // opaquelocktoken:<uuid>
	owner  string
	scope  string // "exclusive" or "shared"
	depth  string // "0" or "infinity"
	expiry time.Time
}

type server struct {
	h     kernel.Handler
	opts  Options
	mu    sync.Mutex
	data  map[string]*entry
	locks map[string][]*davLock // path -> locks held on it (shared: many)
}

func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

func ServeWithOptions(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	if opts.MaxBody <= 0 {
		opts.MaxBody = 64 << 20
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &server{
		h: h, opts: opts,
		data:  map[string]*entry{"/": {isDir: true, mod: time.Now().UTC()}},
		locks: map[string][]*davLock{},
	}
	go http.Serve(ln, http.HandlerFunc(s.handleHTTP))
	return ln, nil
}

func clean(p string) string {
	if p == "" {
		return "/"
	}
	return path.Clean("/" + p)
}

func (s *server) call(op, target string, body []byte) (*kernel.Reply, error) {
	return s.h.Handle(context.Background(), &kernel.Interaction{
		Protocol: "webdav", Kind: kernel.KindRequestReply, Operation: op,
		Target: target, Args: []string{target}, Body: body,
	})
}

func esc(s string) string {
	var b strings.Builder
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

// --- locking ---

// purgeExpiredLocked drops expired locks. Caller holds s.mu.
func (s *server) purgeExpiredLocked() {
	now := time.Now()
	for p, ls := range s.locks {
		kept := ls[:0]
		for _, l := range ls {
			if now.Before(l.expiry) {
				kept = append(kept, l)
			}
		}
		if len(kept) == 0 {
			delete(s.locks, p)
		} else {
			s.locks[p] = kept
		}
	}
}

type lockRef struct {
	path string
	lock *davLock
}

// coveringLocksLocked returns every lock covering p: locks on p itself,
// infinity-depth locks on ancestors, and (for subtree operations) locks
// on descendants. Caller holds s.mu.
func (s *server) coveringLocksLocked(p string, subtree bool) []lockRef {
	s.purgeExpiredLocked()
	var out []lockRef
	for lp, ls := range s.locks {
		cover := lp == p ||
			(subtree && strings.HasPrefix(lp, strings.TrimSuffix(p, "/")+"/"))
		for _, l := range ls {
			if cover || (l.depth == "infinity" &&
				strings.HasPrefix(p, strings.TrimSuffix(lp, "/")+"/")) {
				out = append(out, lockRef{lp, l})
			}
		}
	}
	return out
}

func entryEtag(e *entry) string {
	if e == nil || e.isDir {
		return ""
	}
	sum := md5.Sum(e.data)
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

// checkWrite gates a modifying request on p. It writes the error and
// returns false when the If header evaluates false (412) or a covering
// lock is not satisfied by the submitted tokens (423). Satisfaction:
// every exclusive covering lock's token must be submitted; for a group
// of shared locks on one path, any one holder's token suffices.
func (s *server) checkWrite(w http.ResponseWriter, r *http.Request, p string, subtree bool) bool {
	s.mu.Lock()
	covering := s.coveringLocksLocked(p, subtree)
	etag := entryEtag(s.data[p])
	s.mu.Unlock()

	ifHeader := r.Header.Get("If")
	tokenOK := func(tok string) bool {
		for _, ref := range covering {
			if ref.lock.token == tok {
				return true
			}
		}
		return false
	}
	if !evalIf(ifHeader, p, tokenOK, etag) {
		http.Error(w, "If header precondition failed", 412)
		return false
	}
	if len(covering) == 0 {
		return true
	}
	submitted := submittedTokens(ifHeader, p)
	// Group covering locks by lock-root path.
	groups := map[string][]*davLock{}
	for _, ref := range covering {
		groups[ref.path] = append(groups[ref.path], ref.lock)
	}
	for _, ls := range groups {
		satisfied := false
		hasExclusive := false
		for _, l := range ls {
			if l.scope == "exclusive" {
				hasExclusive = true
				if submitted[l.token] {
					satisfied = true
				}
			}
		}
		if !hasExclusive {
			for _, l := range ls {
				if submitted[l.token] {
					satisfied = true
				}
			}
		}
		if !satisfied {
			writeLocked(w)
			return false
		}
	}
	return true
}

func writeLocked(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(423)
	io.WriteString(w, xml.Header+`<D:error xmlns:D="DAV:"><D:lock-token-submitted/></D:error>`)
}

func newLockToken() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("opaquelocktoken:%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func parseTimeout(h string) time.Duration {
	// "Infinite", "Second-600", possibly a comma list of preferences.
	for _, part := range strings.Split(h, ",") {
		part = strings.TrimSpace(part)
		if strings.EqualFold(part, "Infinite") {
			return time.Hour
		}
		if strings.HasPrefix(strings.ToLower(part), "second-") {
			if n, err := strconv.Atoi(part[len("Second-"):]); err == nil && n > 0 {
				d := time.Duration(n) * time.Second
				if d > time.Hour {
					d = time.Hour
				}
				return d
			}
		}
	}
	return 600 * time.Second
}

func lockDiscoveryXML(p string, locks []*davLock) string {
	var b strings.Builder
	b.WriteString("<D:lockdiscovery>")
	for _, l := range locks {
		remain := int(time.Until(l.expiry).Seconds())
		if remain < 0 {
			remain = 0
		}
		b.WriteString("<D:activelock>")
		b.WriteString("<D:locktype><D:write/></D:locktype>")
		fmt.Fprintf(&b, "<D:lockscope><D:%s/></D:lockscope>", esc(l.scope))
		fmt.Fprintf(&b, "<D:depth>%s</D:depth>", esc(l.depth))
		if l.owner != "" {
			fmt.Fprintf(&b, "<D:owner>%s</D:owner>", esc(l.owner))
		}
		fmt.Fprintf(&b, "<D:timeout>Second-%d</D:timeout>", remain)
		fmt.Fprintf(&b, "<D:locktoken><D:href>%s</D:href></D:locktoken>", esc(l.token))
		fmt.Fprintf(&b, "<D:lockroot><D:href>%s</D:href></D:lockroot>", esc(p))
		b.WriteString("</D:activelock>")
	}
	b.WriteString("</D:lockdiscovery>")
	return b.String()
}

const supportedLockXML = `<D:supportedlock>` +
	`<D:lockentry><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry>` +
	`<D:lockentry><D:lockscope><D:shared/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry>` +
	`</D:supportedlock>`

func (s *server) handleLock(w http.ResponseWriter, r *http.Request, p string) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	depth := r.Header.Get("Depth")
	if depth != "0" {
		depth = "infinity"
	}
	timeout := parseTimeout(r.Header.Get("Timeout"))

	if len(strings.TrimSpace(string(body))) == 0 {
		// Refresh: If header must submit the token of a covering lock.
		submitted := submittedTokens(r.Header.Get("If"), p)
		s.mu.Lock()
		for _, ref := range s.coveringLocksLocked(p, false) {
			if submitted[ref.lock.token] {
				ref.lock.expiry = time.Now().Add(timeout)
				lp, l := ref.path, ref.lock
				s.mu.Unlock()
				w.Header().Set("Content-Type", "application/xml; charset=utf-8")
				w.Header().Set("Lock-Token", "<"+l.token+">")
				w.WriteHeader(200)
				io.WriteString(w, xml.Header+`<D:prop xmlns:D="DAV:">`+
					lockDiscoveryXML(lp, []*davLock{l})+`</D:prop>`)
				return
			}
		}
		s.mu.Unlock()
		http.Error(w, "no lock to refresh", 412)
		return
	}

	owner, scope, write := parseLockInfo(body)
	if !write || scope == "" {
		http.Error(w, "only exclusive/shared write locks supported", 501)
		return
	}
	s.mu.Lock()
	// Conflict: an exclusive request conflicts with any covering lock;
	// a shared request conflicts only with a covering exclusive lock.
	for _, ref := range s.coveringLocksLocked(p, depth == "infinity") {
		if scope == "exclusive" || ref.lock.scope == "exclusive" {
			s.mu.Unlock()
			writeLocked(w)
			return
		}
	}
	l := &davLock{token: newLockToken(), owner: owner, scope: scope,
		depth: depth, expiry: time.Now().Add(timeout)}
	s.locks[p] = append(s.locks[p], l)
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.Header().Set("Lock-Token", "<"+l.token+">")
	w.WriteHeader(200)
	io.WriteString(w, xml.Header+`<D:prop xmlns:D="DAV:">`+
		lockDiscoveryXML(p, []*davLock{l})+`</D:prop>`)
}

func parseLockInfo(body []byte) (owner, scope string, write bool) {
	dec := xml.NewDecoder(strings.NewReader(string(body)))
	var stack []string
	for {
		tok, err := dec.Token()
		if err != nil {
			return
		}
		switch t := tok.(type) {
		case xml.StartElement:
			stack = append(stack, t.Name.Local)
			switch t.Name.Local {
			case "exclusive", "shared":
				scope = t.Name.Local
			case "write":
				write = true
			}
		case xml.CharData:
			if len(stack) > 0 && (stack[len(stack)-1] == "href" || stack[len(stack)-1] == "owner") {
				if txt := strings.TrimSpace(string(t)); txt != "" && owner == "" {
					owner = txt
				}
			}
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
}

func (s *server) handleUnlock(w http.ResponseWriter, r *http.Request, p string) {
	token := strings.Trim(strings.TrimSpace(r.Header.Get("Lock-Token")), "<>")
	if token == "" {
		http.Error(w, "missing Lock-Token", 400)
		return
	}
	s.mu.Lock()
	s.purgeExpiredLocked()
	// The lock root is p; accept the token wherever it is held so a
	// shared holder can unlock without restating the exact root.
	for lp, ls := range s.locks {
		for i, l := range ls {
			if l.token == token {
				ls = append(ls[:i], ls[i+1:]...)
				if len(ls) == 0 {
					delete(s.locks, lp)
				} else {
					s.locks[lp] = ls
				}
				s.mu.Unlock()
				w.WriteHeader(204)
				return
			}
		}
	}
	s.mu.Unlock()
	http.Error(w, "no such lock", 409)
}

// --- PROPPATCH ---

type propOp struct {
	remove bool
	prop   customProp
}

func parsePropPatch(body []byte) []propOp {
	dec := xml.NewDecoder(strings.NewReader(string(body)))
	var ops []propOp
	var mode string // "set" or "remove"
	inProp := 0
	var cur *customProp
	var text strings.Builder
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch {
			case t.Name.Local == "set" || t.Name.Local == "remove":
				mode = t.Name.Local
			case t.Name.Local == "prop" && mode != "":
				inProp++
			case inProp > 0 && cur == nil:
				cur = &customProp{ns: t.Name.Space, local: t.Name.Local}
				text.Reset()
			}
		case xml.CharData:
			if cur != nil {
				text.WriteString(string(t))
			}
		case xml.EndElement:
			switch {
			case cur != nil && t.Name.Local == cur.local && t.Name.Space == cur.ns:
				cur.value = text.String()
				ops = append(ops, propOp{remove: mode == "remove", prop: *cur})
				cur = nil
			case t.Name.Local == "prop" && inProp > 0:
				inProp--
			case t.Name.Local == "set" || t.Name.Local == "remove":
				mode = ""
			}
		}
	}
	return ops
}

func propElementXML(pr customProp, withValue bool) string {
	val := ""
	if withValue {
		val = esc(pr.value)
	}
	if pr.ns == "DAV:" || pr.ns == "" {
		return fmt.Sprintf("<D:%s>%s</D:%s>", pr.local, val, pr.local)
	}
	return fmt.Sprintf(`<%s xmlns=%q>%s</%s>`, pr.local, pr.ns, val, pr.local)
}

func (s *server) handlePropPatch(w http.ResponseWriter, r *http.Request, p string) {
	if !s.checkWrite(w, r, p, false) {
		return
	}
	if !s.checkVersionWritable(w, p) {
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	ops := parsePropPatch(body)
	s.mu.Lock()
	e, ok := s.data[p]
	if ok {
		if e.props == nil {
			e.props = map[string]customProp{}
		}
		for _, op := range ops {
			key := op.prop.ns + "|" + op.prop.local
			if op.remove {
				delete(e.props, key)
			} else {
				e.props[key] = op.prop
			}
		}
	}
	s.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	var b strings.Builder
	b.WriteString(xml.Header)
	b.WriteString(`<D:multistatus xmlns:D="DAV:"><D:response>`)
	fmt.Fprintf(&b, "<D:href>%s</D:href>", esc(p))
	b.WriteString("<D:propstat><D:prop>")
	for _, op := range ops {
		b.WriteString(propElementXML(op.prop, false))
	}
	b.WriteString("</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>")
	b.WriteString("</D:response></D:multistatus>")
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(207)
	io.WriteString(w, b.String())
}

// --- COPY / MOVE ---

func (s *server) handleCopyMove(w http.ResponseWriter, r *http.Request, p string, move bool) {
	dest := r.Header.Get("Destination")
	if dest == "" {
		http.Error(w, "missing Destination", 400)
		return
	}
	if u, err := url.Parse(dest); err == nil && u.Path != "" {
		dest = u.Path
	}
	dst := clean(dest)
	if dst == p || strings.HasPrefix(dst, strings.TrimSuffix(p, "/")+"/") {
		http.Error(w, "cannot copy/move into itself", 403)
		return
	}
	if !s.checkWrite(w, r, dst, true) || (move && !s.checkWrite(w, r, p, true)) {
		return
	}
	depth := r.Header.Get("Depth")
	if move {
		depth = "infinity"
	} else if depth == "" {
		depth = "infinity"
	}
	overwrite := !strings.EqualFold(r.Header.Get("Overwrite"), "F")

	s.mu.Lock()
	src, ok := s.data[p]
	if !ok {
		s.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	if move && src.versioned && !src.checkedOut && !s.opts.AutoVersion {
		s.mu.Unlock()
		davError(w, 403, "must-be-checked-out")
		return
	}
	_, dstExists := s.data[dst]
	if dstExists && !overwrite {
		s.mu.Unlock()
		http.Error(w, "destination exists", 412)
		return
	}
	if parent := path.Dir(dst); dst != "/" {
		if pe, pok := s.data[parent]; !pok || !pe.isDir {
			s.mu.Unlock()
			http.Error(w, "destination parent missing", 409)
			return
		}
	}
	// Collect source subtree.
	type item struct {
		path string
		e    *entry
	}
	var items []item
	for k, v := range s.data {
		if k == p || (depth != "0" && strings.HasPrefix(k, strings.TrimSuffix(p, "/")+"/")) {
			items = append(items, item{k, v})
		}
	}
	if depth == "0" && src.isDir {
		items = []item{{p, src}}
	}
	// Clear destination subtree if overwriting.
	if dstExists {
		for k := range s.data {
			if k == dst || strings.HasPrefix(k, strings.TrimSuffix(dst, "/")+"/") {
				delete(s.data, k)
			}
		}
	}
	now := time.Now().UTC()
	for _, it := range items {
		np := dst + strings.TrimPrefix(it.path, p)
		ne := &entry{isDir: it.e.isDir, mod: now, data: append([]byte(nil), it.e.data...)}
		if it.e.props != nil {
			ne.props = map[string]customProp{}
			for k, v := range it.e.props {
				ne.props[k] = v
			}
		}
		s.data[np] = ne
	}
	if move {
		for _, it := range items {
			delete(s.data, it.path)
		}
		// Locks on the moved subtree do not travel with it.
		for lp := range s.locks {
			if lp == p || strings.HasPrefix(lp, strings.TrimSuffix(p, "/")+"/") {
				delete(s.locks, lp)
			}
		}
	}
	s.mu.Unlock()

	if s.h != nil {
		for _, it := range items {
			np := dst + strings.TrimPrefix(it.path, p)
			if it.e.isDir {
				s.call("file.mkdir", np, nil)
			} else {
				s.call("file.write", np, it.e.data)
			}
			if move {
				s.call("file.delete", it.path, nil)
			}
		}
	}
	if dstExists {
		w.WriteHeader(204)
	} else {
		w.WriteHeader(201)
	}
}

// --- main handler ---

func (s *server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	p := clean(r.URL.Path)
	if strings.HasPrefix(p, versionHistoryPrefix) {
		s.serveVersionHistory(w, r, p)
		return
	}
	switch r.Method {
	case "OPTIONS":
		w.Header().Set("DAV", "1, 2, version-control, checkout-in-place")
		w.Header().Set("Allow", "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, PROPFIND, PROPPATCH, COPY, MOVE, LOCK, UNLOCK, VERSION-CONTROL, CHECKOUT, CHECKIN, UNCHECKOUT, REPORT")
		w.WriteHeader(200)
	case "VERSION-CONTROL":
		s.handleVersionControl(w, r, p)
	case "CHECKOUT":
		s.handleCheckout(w, r, p)
	case "CHECKIN":
		s.handleCheckin(w, r, p)
	case "UNCHECKOUT":
		s.handleUncheckout(w, r, p)
	case "REPORT":
		s.handleReport(w, r, p)
	case "LOCK":
		s.handleLock(w, r, p)
	case "UNLOCK":
		s.handleUnlock(w, r, p)
	case "PROPPATCH":
		s.handlePropPatch(w, r, p)
	case "COPY":
		s.handleCopyMove(w, r, p, false)
	case "MOVE":
		s.handleCopyMove(w, r, p, true)
	case http.MethodPut:
		if !s.checkWrite(w, r, p, false) {
			return
		}
		if !s.checkVersionWritable(w, p) {
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, s.opts.MaxBody+1))
		if err != nil || int64(len(body)) > s.opts.MaxBody {
			http.Error(w, "too large", 413)
			return
		}
		if s.h != nil {
			if _, err := s.call("file.write", p, body); err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
		}
		s.mu.Lock()
		old, existed := s.data[p]
		ne := &entry{data: append([]byte(nil), body...), mod: time.Now().UTC()}
		if existed {
			ne.props = old.props
			ne.versioned, ne.checkedOut, ne.versions = old.versioned, old.checkedOut, old.versions
			if ne.versioned && !ne.checkedOut && s.opts.AutoVersion {
				// Auto check-out/in: the new content is a new version.
				ne.versions = append(ne.versions, davVersion{
					name: fmt.Sprint(len(ne.versions) + 1),
					data: append([]byte(nil), body...), mod: ne.mod})
			}
		}
		s.data[p] = ne
		s.mu.Unlock()
		if existed {
			w.WriteHeader(204)
		} else {
			w.WriteHeader(201)
		}
	case http.MethodGet, http.MethodHead:
		var data []byte
		if s.h != nil {
			rep, err := s.call("file.read", p, nil)
			if err != nil || rep == nil || rep.Status == 404 {
				s.mu.Lock()
				e, ok := s.data[p]
				s.mu.Unlock()
				if !ok || e.isDir {
					http.NotFound(w, r)
					return
				}
				data = e.data
			} else {
				data = rep.Body
			}
		} else {
			s.mu.Lock()
			e, ok := s.data[p]
			s.mu.Unlock()
			if !ok || e.isDir {
				http.NotFound(w, r)
				return
			}
			data = e.data
		}
		etag := entryEtag(&entry{data: data})
		if ifH := r.Header.Get("If"); ifH != "" {
			s.mu.Lock()
			covering := s.coveringLocksLocked(p, false)
			s.mu.Unlock()
			tokenOK := func(tok string) bool {
				for _, ref := range covering {
					if ref.lock.token == tok {
						return true
					}
				}
				return false
			}
			if !evalIf(ifH, p, tokenOK, etag) {
				http.Error(w, "If header precondition failed", 412)
				return
			}
		}
		w.Header().Set("ETag", etag)
		w.Header().Set("Content-Length", fmt.Sprint(len(data)))
		w.WriteHeader(200)
		if r.Method == http.MethodGet {
			w.Write(data)
		}
	case http.MethodDelete:
		if !s.checkWrite(w, r, p, true) {
			return
		}
		if !s.checkVersionWritable(w, p) {
			return
		}
		if s.h != nil {
			s.call("file.delete", p, nil)
		}
		s.mu.Lock()
		_, ok := s.data[p]
		for k := range s.data {
			if k == p || strings.HasPrefix(k, strings.TrimSuffix(p, "/")+"/") {
				delete(s.data, k)
			}
		}
		s.mu.Unlock()
		if !ok && s.h == nil {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(204)
	case "MKCOL":
		if !s.checkWrite(w, r, p, false) {
			return
		}
		if s.h != nil {
			s.call("file.mkdir", p, nil)
		}
		s.mu.Lock()
		if _, ok := s.data[p]; ok {
			s.mu.Unlock()
			http.Error(w, "exists", 405)
			return
		}
		s.data[p] = &entry{isDir: true, mod: time.Now().UTC()}
		s.mu.Unlock()
		w.WriteHeader(201)
	case "PROPFIND":
		s.propfind(w, r, p)
	default:
		http.Error(w, "method not supported in subset", 405)
	}
}

func (s *server) propfind(w http.ResponseWriter, r *http.Request, p string) {
	depth := r.Header.Get("Depth")
	if depth == "" {
		depth = "1"
	}
	s.mu.Lock()
	e, ok := s.data[p]
	var names []string
	entries := map[string]*entry{}
	if ok {
		entries[p] = e
		names = append(names, p)
		if e.isDir && depth != "0" {
			for k, v := range s.data {
				if k == p {
					continue
				}
				parent := path.Dir(k)
				if parent == p || (depth == "infinity" && strings.HasPrefix(k, strings.TrimSuffix(p, "/")+"/")) {
					entries[k] = v
					names = append(names, k)
				}
			}
		}
	}
	locksCopy := map[string][]*davLock{}
	s.purgeExpiredLocked()
	for lp, l := range s.locks {
		locksCopy[lp] = l
	}
	s.mu.Unlock()
	if !ok {
		if s.h != nil {
			if rep, err := s.call("file.stat", p, nil); err == nil && rep != nil && rep.Status != 404 {
				names = []string{p}
				entries[p] = &entry{data: rep.Body, mod: time.Now().UTC()}
				ok = true
			}
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteString(xml.Header)
	b.WriteString(`<D:multistatus xmlns:D="DAV:">`)
	for _, n := range names {
		ent := entries[n]
		href := n
		if ent.isDir && !strings.HasSuffix(href, "/") {
			href += "/"
		}
		b.WriteString("<D:response>")
		fmt.Fprintf(&b, "<D:href>%s</D:href>", esc(href))
		b.WriteString("<D:propstat><D:prop>")
		display := path.Base(n)
		if n == "/" {
			display = ""
		}
		fmt.Fprintf(&b, "<D:displayname>%s</D:displayname>", esc(display))
		if ent.isDir {
			b.WriteString("<D:resourcetype><D:collection/></D:resourcetype>")
		} else {
			b.WriteString("<D:resourcetype/>")
			fmt.Fprintf(&b, "<D:getcontentlength>%d</D:getcontentlength>", len(ent.data))
		}
		fmt.Fprintf(&b, "<D:getlastmodified>%s</D:getlastmodified>", ent.mod.Format(http.TimeFormat))
		// Custom properties, sorted for determinism.
		keys := make([]string, 0, len(ent.props))
		for k := range ent.props {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			b.WriteString(propElementXML(ent.props[k], true))
		}
		if !ent.isDir {
			fmt.Fprintf(&b, "<D:getetag>%s</D:getetag>", esc(entryEtag(ent)))
		}
		if ls, locked := locksCopy[n]; locked && len(ls) > 0 {
			b.WriteString(lockDiscoveryXML(n, ls))
		}
		b.WriteString(versionPropsXML(n, ent))
		b.WriteString(supportedLockXML)
		b.WriteString("</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>")
		b.WriteString("</D:response>")
	}
	b.WriteString("</D:multistatus>")
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(207)
	io.WriteString(w, b.String())
}
