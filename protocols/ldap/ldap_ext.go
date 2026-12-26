package ldap

// LDAP controls (RFC 4511 §4.1.11), Simple Paged Results (RFC 2696),
// Persistent Search + Entry Change Notification (draft-ietf-ldapext-
// psearch-03, the de-facto OIDs), and referral handling (RFC 4511
// §4.1.10 SearchResultReference + referral in LDAPResult, RFC 4516 URL
// parsing, a client-side chase helper).
//
// Honest limits: paging snapshots are held in memory per Directory
// (cookie = opaque token; a cookie from another process is invalid),
// persistent search occupies its connection (any further message or a
// disconnect ends it and the connection; Abandon is not separately
// processed), no modifyDN so change type 8 never fires, and referral
// chasing delegates the actual search to a caller callback (no built-in
// LDAP client connection management).

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

// Control OIDs.
const (
	OIDPagedResults            = "1.2.840.113556.1.4.319"
	OIDPersistentSearch        = "2.16.840.1.101.3.4.3.1"
	OIDEntryChangeNotification = "2.16.840.1.101.3.4.3.2"
	OIDManageDsaIT             = "2.16.840.1.113730.3.4.2"
)

// Change types (persistent search bitmask / ECN enumerated values).
const (
	ChangeAdd    = 1
	ChangeDelete = 2
	ChangeModify = 4
	ChangeModDN  = 8
)

// Control is one LDAP control. HasValue distinguishes an absent
// controlValue from an empty one.
type Control struct {
	Type     string // OID
	Critical bool
	Value    []byte
	HasValue bool
}

func berBool(v bool) []byte {
	if v {
		return berTLV(0x01, []byte{0xff})
	}
	return berTLV(0x01, []byte{0})
}

func encodeControls(controls []Control) []byte {
	if len(controls) == 0 {
		return nil
	}
	var list []byte
	for _, c := range controls {
		content := berString(c.Type)
		if c.Critical {
			content = append(content, berBool(true)...)
		}
		if c.HasValue {
			content = append(content, berTLV(0x04, c.Value)...)
		}
		list = append(list, berTLV(0x30, content)...)
	}
	return berTLV(0xa0, list) // [0] controls
}

func parseControls(content []byte) ([]Control, error) {
	r := &berReader{b: content}
	var out []Control
	for r.pos < len(r.b) {
		seq, err := r.expect(0x30, "control SEQUENCE")
		if err != nil {
			return nil, err
		}
		cr := &berReader{b: seq}
		oid, err := cr.expect(0x04, "controlType")
		if err != nil {
			return nil, err
		}
		c := Control{Type: string(oid)}
		for cr.pos < len(cr.b) {
			tag, val, err := cr.readTLV()
			if err != nil {
				return nil, err
			}
			switch tag {
			case 0x01: // criticality BOOLEAN
				c.Critical = len(val) > 0 && val[0] != 0
			case 0x04: // controlValue
				c.Value = append([]byte(nil), val...)
				c.HasValue = true
			default:
				return nil, malformed("control field tag %#x", tag)
			}
		}
		out = append(out, c)
	}
	return out, nil
}

// FindControl returns the first control with the given OID.
func FindControl(controls []Control, oid string) (Control, bool) {
	for _, c := range controls {
		if c.Type == oid {
			return c, true
		}
	}
	return Control{}, false
}

func wrapMessageControls(id int64, opTag byte, opContent []byte, controls []Control) []byte {
	body := append(berInt(id), berTLV(opTag, opContent)...)
	body = append(body, encodeControls(controls)...)
	return berTLV(0x30, body)
}

// EncodeSearchRequestWithControls is EncodeSearchRequest plus controls.
func EncodeSearchRequestWithControls(id int64, baseDN string, scope int64,
	filter *Filter, attrs []string, controls []Control) ([]byte, error) {
	content, err := searchRequestContent(baseDN, scope, filter, attrs)
	if err != nil {
		return nil, err
	}
	return wrapMessageControls(id, TagSearchRequest, content, controls), nil
}

// EncodeSearchResultEntryWithControls is EncodeSearchResultEntry plus
// controls (e.g. Entry Change Notification on persistent search).
func EncodeSearchResultEntryWithControls(id int64, dn string,
	attrs map[string][]string, controls []Control) []byte {
	return wrapMessageControls(id, TagSearchResultEntry,
		searchResultEntryContent(dn, attrs), controls)
}

// EncodeSearchResultDoneWithControls is EncodeSearchResultDone plus
// controls (e.g. the paged-results response control).
func EncodeSearchResultDoneWithControls(id, resultCode int64, diagnostic string,
	controls []Control) []byte {
	return wrapMessageControls(id, TagSearchResultDone,
		ldapResultContent(resultCode, "", diagnostic), controls)
}

// EncodeSearchResultReference encodes a SearchResultReference
// ([APPLICATION 19], SEQUENCE OF referral URLs).
func EncodeSearchResultReference(id int64, urls []string) []byte {
	var content []byte
	for _, u := range urls {
		content = append(content, berString(u)...)
	}
	return wrapMessage(id, TagSearchResultReference, content)
}

func ldapResultContentReferral(code int64, matchedDN, diagnostic string, urls []string) []byte {
	out := ldapResultContent(code, matchedDN, diagnostic)
	if len(urls) > 0 {
		var refs []byte
		for _, u := range urls {
			refs = append(refs, berString(u)...)
		}
		out = append(out, berTLV(0xa3, refs)...) // [3] referral
	}
	return out
}

// EncodeResultResponseReferral encodes an LDAPResult response carrying
// referral URLs (resultCode is normally ResultReferral, 10).
func EncodeResultResponseReferral(id int64, opTag byte, resultCode int64,
	matchedDN, diagnostic string, urls []string) []byte {
	return wrapMessage(id, opTag,
		ldapResultContentReferral(resultCode, matchedDN, diagnostic, urls))
}

// --- Simple Paged Results (RFC 2696) ---

// PagedResults is the paged-results control value: page size and the
// opaque cookie (empty cookie starts/abandons; in a response, an empty
// cookie means no more pages, and Size is the server's estimate of the
// total result count).
type PagedResults struct {
	Size   int64
	Cookie []byte
}

// EncodeValue encodes the control value SEQUENCE { size, cookie }.
func (p *PagedResults) EncodeValue() []byte {
	content := append(berInt(p.Size), berTLV(0x04, p.Cookie)...)
	return berTLV(0x30, content)
}

// DecodePagedResultsValue parses a paged-results control value.
func DecodePagedResultsValue(b []byte) (*PagedResults, error) {
	r := &berReader{b: b}
	content, err := r.expect(0x30, "paged results SEQUENCE")
	if err != nil {
		return nil, err
	}
	inner := &berReader{b: content}
	sizeContent, err := inner.expect(0x02, "paged size INTEGER")
	if err != nil {
		return nil, err
	}
	size, err := parseInt(sizeContent)
	if err != nil {
		return nil, err
	}
	cookie, err := inner.expect(0x04, "paged cookie")
	if err != nil {
		return nil, err
	}
	return &PagedResults{Size: size, Cookie: append([]byte(nil), cookie...)}, nil
}

// Control renders the value as a paged-results Control.
func (p *PagedResults) Control(critical bool) Control {
	return Control{Type: OIDPagedResults, Critical: critical,
		Value: p.EncodeValue(), HasValue: true}
}

// FindPagedResults extracts the paged-results control, if present.
func FindPagedResults(controls []Control) (*PagedResults, bool, error) {
	c, ok := FindControl(controls, OIDPagedResults)
	if !ok {
		return nil, false, nil
	}
	p, err := DecodePagedResultsValue(c.Value)
	if err != nil {
		return nil, true, err
	}
	return p, true, nil
}

// SearchPaged serves one page of a search. An empty cookie starts a new
// snapshot of the full result set (held in memory; later directory
// changes do not affect the snapshot); a non-empty cookie continues it.
// Size 0 with a cookie abandons the snapshot. The returned nextCookie
// is empty on the last page; total is the snapshot size. An unknown
// cookie yields ResultOperationsError.
func (d *Directory) SearchPaged(baseDN string, scope int64, filter *Filter,
	attrs []string, size int64, cookie []byte) (entries []Entry, nextCookie []byte, total int, code int64) {
	if size < 0 {
		return nil, nil, 0, ResultProtocolError
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pagers == nil {
		d.pagers = map[string]*pagedSnapshot{}
	}
	var snap *pagedSnapshot
	var token string
	if len(cookie) == 0 {
		if size == 0 {
			return nil, nil, 0, ResultSuccess // abandon with nothing held
		}
		// Snapshot under the write lock via the unlocked search core.
		all, code := d.searchLocked(baseDN, scope, filter, attrs, 0)
		if code != ResultSuccess {
			return nil, nil, 0, code
		}
		var raw [12]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, nil, 0, ResultOperationsError
		}
		token = hex.EncodeToString(raw[:])
		snap = &pagedSnapshot{entries: all}
		d.pagers[token] = snap
	} else {
		token = string(cookie)
		var ok bool
		snap, ok = d.pagers[token]
		if !ok {
			return nil, nil, 0, ResultOperationsError
		}
		if size == 0 { // abandon
			delete(d.pagers, token)
			return nil, nil, len(snap.entries), ResultSuccess
		}
	}
	total = len(snap.entries)
	end := snap.offset + int(size)
	if end > total {
		end = total
	}
	entries = append([]Entry(nil), snap.entries[snap.offset:end]...)
	snap.offset = end
	if end >= total {
		delete(d.pagers, token)
		return entries, nil, total, ResultSuccess
	}
	return entries, []byte(token), total, ResultSuccess
}

type pagedSnapshot struct {
	entries []Entry
	offset  int
}

// --- Persistent Search + Entry Change Notification ---

// PersistentSearch is the persistent-search control value.
type PersistentSearch struct {
	ChangeTypes int64 // bitmask of ChangeAdd/Delete/Modify/ModDN
	ChangesOnly bool  // skip the initial result set
	ReturnECs   bool  // attach Entry Change Notification controls
}

// EncodeValue encodes SEQUENCE { changeTypes, changesOnly, returnECs }.
func (p *PersistentSearch) EncodeValue() []byte {
	content := berInt(p.ChangeTypes)
	content = append(content, berBool(p.ChangesOnly)...)
	content = append(content, berBool(p.ReturnECs)...)
	return berTLV(0x30, content)
}

// DecodePersistentSearchValue parses a persistent-search control value.
func DecodePersistentSearchValue(b []byte) (*PersistentSearch, error) {
	r := &berReader{b: b}
	content, err := r.expect(0x30, "persistent search SEQUENCE")
	if err != nil {
		return nil, err
	}
	inner := &berReader{b: content}
	ctContent, err := inner.expect(0x02, "changeTypes INTEGER")
	if err != nil {
		return nil, err
	}
	ct, err := parseInt(ctContent)
	if err != nil {
		return nil, err
	}
	p := &PersistentSearch{ChangeTypes: ct}
	for _, dst := range []*bool{&p.ChangesOnly, &p.ReturnECs} {
		c, err := inner.expect(0x01, "persistent search BOOLEAN")
		if err != nil {
			return nil, err
		}
		*dst = len(c) > 0 && c[0] != 0
	}
	return p, nil
}

// Control renders the value as a persistent-search Control.
func (p *PersistentSearch) Control(critical bool) Control {
	return Control{Type: OIDPersistentSearch, Critical: critical,
		Value: p.EncodeValue(), HasValue: true}
}

// FindPersistentSearch extracts the persistent-search control.
func FindPersistentSearch(controls []Control) (*PersistentSearch, bool, error) {
	c, ok := FindControl(controls, OIDPersistentSearch)
	if !ok {
		return nil, false, nil
	}
	p, err := DecodePersistentSearchValue(c.Value)
	if err != nil {
		return nil, true, err
	}
	return p, true, nil
}

// EntryChangeNotification is the ECN control value attached to entries
// delivered by a persistent search.
type EntryChangeNotification struct {
	ChangeType      int64 // ChangeAdd/Delete/Modify/ModDN
	PreviousDN      string
	ChangeNumber    int64
	HasChangeNumber bool
}

// EncodeValue encodes SEQUENCE { changeType ENUMERATED,
// previousDN [0] OPTIONAL, changeNumber [1] OPTIONAL }.
func (e *EntryChangeNotification) EncodeValue() []byte {
	content := berEnum(e.ChangeType)
	if e.PreviousDN != "" {
		content = append(content, berTLV(0x80, []byte(e.PreviousDN))...)
	}
	if e.HasChangeNumber {
		// [1] primitive wrapping the INTEGER content bytes.
		intBytes := berInt(e.ChangeNumber)
		content = append(content, berTLV(0x81, intBytes[2:])...)
	}
	return berTLV(0x30, content)
}

// DecodeEntryChangeNotificationValue parses an ECN control value.
func DecodeEntryChangeNotificationValue(b []byte) (*EntryChangeNotification, error) {
	r := &berReader{b: b}
	content, err := r.expect(0x30, "ECN SEQUENCE")
	if err != nil {
		return nil, err
	}
	inner := &berReader{b: content}
	ctContent, err := inner.expect(0x0a, "changeType ENUMERATED")
	if err != nil {
		return nil, err
	}
	ct, err := parseInt(ctContent)
	if err != nil {
		return nil, err
	}
	e := &EntryChangeNotification{ChangeType: ct}
	for inner.pos < len(inner.b) {
		tag, val, err := inner.readTLV()
		if err != nil {
			return nil, err
		}
		switch tag {
		case 0x80:
			e.PreviousDN = string(val)
		case 0x81:
			n, err := parseInt(val)
			if err != nil {
				return nil, err
			}
			e.ChangeNumber, e.HasChangeNumber = n, true
		default:
			return nil, malformed("ECN field tag %#x", tag)
		}
	}
	return e, nil
}

// Control renders the value as an ECN Control.
func (e *EntryChangeNotification) Control() Control {
	return Control{Type: OIDEntryChangeNotification,
		Value: e.EncodeValue(), HasValue: true}
}

// FindEntryChangeNotification extracts the ECN control from a message.
func FindEntryChangeNotification(controls []Control) (*EntryChangeNotification, bool, error) {
	c, ok := FindControl(controls, OIDEntryChangeNotification)
	if !ok {
		return nil, false, nil
	}
	e, err := DecodeEntryChangeNotificationValue(c.Value)
	if err != nil {
		return nil, true, err
	}
	return e, true, nil
}

// ChangeEvent is one directory change delivered to Subscribe watchers
// and persistent searches. Entry is the post-change entry for
// add/modify and the pre-change entry for delete.
type ChangeEvent struct {
	Type         int64 // ChangeAdd/Delete/Modify/ModDN
	DN           string
	PreviousDN   string
	Entry        Entry
	ChangeNumber int64
}

// Subscribe registers a change watcher. Events are delivered
// non-blocking: a watcher whose buffer (default 16) is full drops
// events rather than stalling writers. The returned cancel function
// unregisters and is idempotent; the channel is not closed (so a
// sender never panics), receivers should select on their own done
// channel as well.
func (d *Directory) Subscribe(buffer int) (<-chan ChangeEvent, func()) {
	if buffer <= 0 {
		buffer = 16
	}
	ch := make(chan ChangeEvent, buffer)
	d.mu.Lock()
	if d.watchers == nil {
		d.watchers = map[uint64]chan ChangeEvent{}
	}
	d.nextWatcher++
	id := d.nextWatcher
	d.watchers[id] = ch
	d.mu.Unlock()
	var onceDone bool // guarded by d.mu
	cancel := func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if onceDone {
			return
		}
		onceDone = true
		delete(d.watchers, id)
	}
	return ch, cancel
}

// emitLocked notifies watchers; caller holds d.mu.
func (d *Directory) emitLocked(ev ChangeEvent) {
	d.changeSeq++
	ev.ChangeNumber = d.changeSeq
	for _, ch := range d.watchers {
		select {
		case ch <- ev:
		default: // slow watcher drops; writers never block
		}
	}
}

// --- Referrals ---

// ReferralRule declares a naming context this server does not hold:
// searches at or below BaseDN get a SearchResultReference to URLs, and
// subtree searches from above BaseDN get the reference after any local
// entries.
type ReferralRule struct {
	BaseDN string
	URLs   []string
}

// referralForBase returns URLs when baseDN is at/below a referral base
// that the directory does not itself hold.
func referralForBase(opts *Options, baseDN string) []string {
	if opts == nil {
		return nil
	}
	base := normalizeDN(baseDN)
	for _, rule := range opts.Referrals {
		ruleBase := normalizeDN(rule.BaseDN)
		if base == ruleBase || strings.HasSuffix(base, ","+ruleBase) {
			if opts.Directory != nil {
				if _, ok := opts.Directory.Get(rule.BaseDN); ok {
					continue // held locally after all
				}
			}
			return rule.URLs
		}
	}
	return nil
}

// crossingReferrals returns references for referral bases strictly
// below the search base (subtree/one-level searches that cross into a
// referred naming context).
func crossingReferrals(opts *Options, msg *Message) [][]string {
	if opts == nil || msg.Scope == 0 {
		return nil
	}
	base := normalizeDN(msg.BaseDN)
	var out [][]string
	for _, rule := range opts.Referrals {
		ruleBase := normalizeDN(rule.BaseDN)
		if ruleBase == base {
			continue
		}
		if base == "" || strings.HasSuffix(ruleBase, ","+base) {
			if msg.Scope == 1 && parentDN(ruleBase) != base {
				continue
			}
			if opts.Directory != nil {
				if _, ok := opts.Directory.Get(rule.BaseDN); ok {
					continue
				}
			}
			out = append(out, rule.URLs)
		}
	}
	return out
}

// LDAPURL is a parsed ldap:// / ldaps:// URL (RFC 4516 subset):
// scheme://host[:port]/dn?attributes?scope?filter?extensions.
type LDAPURL struct {
	Scheme     string
	Host       string
	DN         string
	Attributes []string
	Scope      int64 // 0 base (default), 1 one, 2 sub
	Filter     string
	Extensions []string
}

// ParseLDAPURL parses an LDAP URL. The filter is returned as text;
// parse it with ParseFilterString (ldap_v4.go).
func ParseLDAPURL(raw string) (*LDAPURL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, malformed("bad LDAP URL %q", raw)
	}
	if u.Scheme != "ldap" && u.Scheme != "ldaps" {
		return nil, malformed("LDAP URL scheme %q", u.Scheme)
	}
	out := &LDAPURL{Scheme: u.Scheme, Host: u.Host}
	dn := strings.TrimPrefix(u.Path, "/")
	if unescaped, err := url.PathUnescape(dn); err == nil {
		dn = unescaped
	}
	out.DN = dn
	if u.RawQuery != "" {
		parts := strings.Split(u.RawQuery, "?")
		unescape := func(s string) string {
			if v, err := url.QueryUnescape(s); err == nil {
				return v
			}
			return s
		}
		if len(parts) > 0 && parts[0] != "" {
			out.Attributes = strings.Split(unescape(parts[0]), ",")
		}
		if len(parts) > 1 {
			switch strings.ToLower(parts[1]) {
			case "", "base":
				out.Scope = 0
			case "one":
				out.Scope = 1
			case "sub":
				out.Scope = 2
			default:
				return nil, malformed("LDAP URL scope %q", parts[1])
			}
		}
		if len(parts) > 2 {
			out.Filter = unescape(parts[2])
		}
		if len(parts) > 3 && parts[3] != "" {
			out.Extensions = strings.Split(unescape(parts[3]), ",")
		}
	}
	return out, nil
}

// ReferralSearchFunc performs one search against a referral URL and
// returns entries plus any further referral URLs it produced.
type ReferralSearchFunc func(url string) (entries []Entry, referrals []string, err error)

// ChaseReferrals follows referral URLs breadth-first using search,
// collecting entries, skipping already-visited URLs (loop protection)
// and stopping after maxHops followed referrals (maxHops <= 0 means
// 10). A search error aborts the chase.
func ChaseReferrals(urls []string, maxHops int, search ReferralSearchFunc) ([]Entry, error) {
	if maxHops <= 0 {
		maxHops = 10
	}
	visited := map[string]bool{}
	queue := append([]string(nil), urls...)
	var out []Entry
	hops := 0
	for len(queue) > 0 {
		next := queue[0]
		queue = queue[1:]
		if visited[next] {
			continue
		}
		visited[next] = true
		if hops >= maxHops {
			return out, malformed("referral chase exceeded %d hops", maxHops)
		}
		hops++
		entries, referrals, err := search(next)
		if err != nil {
			return out, err
		}
		out = append(out, entries...)
		queue = append(queue, referrals...)
	}
	return out, nil
}

// --- Server-side search handling (paged / persistent / referral) ---

func entryAttrsFor(msg *Message, e Entry) map[string][]string {
	if !msg.TypesOnly {
		return e.Attrs
	}
	attrs := map[string][]string{}
	for name := range e.Attrs {
		attrs[name] = nil
	}
	return attrs
}

// handleSearchConn serves one SearchRequest. It returns false when the
// connection should close (write error, or a persistent search ended).
func handleSearchConn(c net.Conn, r *bufio.Reader, msg *Message,
	h kernel.Handler, opts *Options) bool {
	// Unknown critical controls are refused, per RFC 4511.
	for _, ctl := range msg.Controls {
		if ctl.Critical && ctl.Type != OIDPagedResults &&
			ctl.Type != OIDPersistentSearch {
			_, err := c.Write(EncodeSearchResultDone(msg.MessageID,
				ResultUnavailableCriticalExtension,
				"unsupported critical control "+ctl.Type))
			return err == nil
		}
	}
	// Referral: the whole base is in a naming context we do not hold.
	if urls := referralForBase(opts, msg.BaseDN); len(urls) > 0 {
		if _, err := c.Write(EncodeSearchResultReference(msg.MessageID, urls)); err != nil {
			return false
		}
		_, err := c.Write(EncodeSearchResultDone(msg.MessageID, ResultSuccess, ""))
		return err == nil
	}
	if opts == nil || opts.Directory == nil {
		return handleSearchViaHandler(c, msg, h)
	}
	dir := opts.Directory

	if psearch, present, err := FindPersistentSearch(msg.Controls); present {
		if err != nil {
			_, werr := c.Write(EncodeSearchResultDone(msg.MessageID,
				ResultProtocolError, "bad persistent search control"))
			return werr == nil
		}
		return servePersistentSearch(c, r, msg, dir, psearch)
	}

	if paged, present, err := FindPagedResults(msg.Controls); present {
		if err != nil {
			_, werr := c.Write(EncodeSearchResultDone(msg.MessageID,
				ResultProtocolError, "bad paged results control"))
			return werr == nil
		}
		entries, nextCookie, total, code := dir.SearchPaged(msg.BaseDN,
			msg.Scope, msg.Filter, msg.Attributes, paged.Size, paged.Cookie)
		for _, e := range entries {
			if _, err := c.Write(EncodeSearchResultEntry(msg.MessageID, e.DN,
				entryAttrsFor(msg, e))); err != nil {
				return false
			}
		}
		if code == ResultSuccess {
			for _, urls := range crossingReferrals(opts, msg) {
				if _, err := c.Write(EncodeSearchResultReference(msg.MessageID, urls)); err != nil {
					return false
				}
			}
		}
		respControl := (&PagedResults{Size: int64(total), Cookie: nextCookie}).Control(false)
		_, err := c.Write(EncodeSearchResultDoneWithControls(msg.MessageID,
			code, "", []Control{respControl}))
		return err == nil
	}

	entries, code := dir.Search(msg.BaseDN, msg.Scope, msg.Filter,
		msg.Attributes, msg.SizeLimit)
	for _, e := range entries {
		if _, err := c.Write(EncodeSearchResultEntry(msg.MessageID, e.DN,
			entryAttrsFor(msg, e))); err != nil {
			return false
		}
	}
	if code == ResultSuccess {
		for _, urls := range crossingReferrals(opts, msg) {
			if _, err := c.Write(EncodeSearchResultReference(msg.MessageID, urls)); err != nil {
				return false
			}
		}
	}
	_, err := c.Write(EncodeSearchResultDone(msg.MessageID, code, ""))
	return err == nil
}

// handleSearchViaHandler is the no-Directory search path: the kernel
// handler receives directory.search (see Serve). Paged/persistent
// controls need a Directory and are refused here if critical.
func handleSearchViaHandler(c net.Conn, msg *Message, h kernel.Handler) bool {
	var reply *kernel.Reply
	code := int64(ResultSuccess)
	if h != nil {
		meta := map[string]string{"scope": fmt.Sprint(msg.Scope)}
		if msg.Filter != nil {
			meta["filter_attribute"] = msg.Filter.Attribute
			meta["filter_value"] = msg.Filter.Value
		}
		var err error
		reply, err = h.Handle(context.Background(), &kernel.Interaction{
			Protocol: "ldap", Kind: kernel.KindRequestReply, Operation: "directory.search",
			Target: msg.BaseDN, Args: msg.Attributes, Metadata: meta,
		})
		if err != nil {
			code = ResultOperationsError
		}
	}
	if code == ResultSuccess && reply != nil && len(reply.Args) > 0 {
		attrs := map[string][]string{}
		if len(reply.Body) > 0 {
			attrs["cn"] = []string{string(reply.Body)}
		}
		if _, err := c.Write(EncodeSearchResultEntry(msg.MessageID, reply.Args[0], attrs)); err != nil {
			return false
		}
	}
	_, err := c.Write(EncodeSearchResultDone(msg.MessageID, code, ""))
	return err == nil
}

// servePersistentSearch streams change notifications until the client
// disconnects or sends anything else; the connection then closes
// (subset: the search occupies the connection). It always returns
// false. No SearchResultDone is sent while the search is live, per
// the persistent-search draft.
func servePersistentSearch(c net.Conn, r *bufio.Reader, msg *Message,
	dir *Directory, ps *PersistentSearch) bool {
	// Subscribe before the initial search so no change is missed; a
	// change racing the initial set may be delivered twice (subset).
	events, cancel := dir.Subscribe(64)
	defer cancel()
	if !ps.ChangesOnly {
		entries, code := dir.Search(msg.BaseDN, msg.Scope, msg.Filter,
			msg.Attributes, msg.SizeLimit)
		if code != ResultSuccess {
			_, _ = c.Write(EncodeSearchResultDone(msg.MessageID, code, ""))
			return false
		}
		for _, e := range entries {
			if _, err := c.Write(EncodeSearchResultEntry(msg.MessageID, e.DN,
				entryAttrsFor(msg, e))); err != nil {
				return false
			}
		}
	}
	// Any further client message (Abandon/Unbind/anything) or a
	// disconnect ends the persistent search.
	done := make(chan struct{})
	go func() {
		_, _ = readMessage(r)
		close(done)
	}()
	base := normalizeDN(msg.BaseDN)
	for {
		select {
		case <-done:
			return false
		case ev := <-events:
			if ps.ChangeTypes&ev.Type == 0 {
				continue
			}
			dn := normalizeDN(ev.DN)
			switch msg.Scope {
			case 0:
				if dn != base {
					continue
				}
			case 1:
				if parentDN(dn) != base {
					continue
				}
			default:
				if !isDescendant(dn, base) {
					continue
				}
			}
			entry := ev.Entry
			if !matchFilter(msg.Filter, &entry) {
				continue
			}
			projected := project(&entry, msg.Attributes)
			var controls []Control
			if ps.ReturnECs {
				controls = append(controls, (&EntryChangeNotification{
					ChangeType: ev.Type, PreviousDN: ev.PreviousDN,
					ChangeNumber: ev.ChangeNumber, HasChangeNumber: true,
				}).Control())
			}
			if _, err := c.Write(EncodeSearchResultEntryWithControls(
				msg.MessageID, ev.DN, entryAttrsFor(msg, projected),
				controls)); err != nil {
				return false
			}
		}
	}
}
