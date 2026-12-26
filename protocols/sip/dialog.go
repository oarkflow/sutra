package sip

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
)

// Dialog state (RFC 3261 §12) and transaction matching (§17) subset.
//
// Honest subset: one dialog's state machine for INVITE/ACK/BYE/CANCEL
// (plus re-INVITE staying confirmed), dialog identification by
// Call-ID + tags, and Via-branch transaction keys. No retransmission
// timers, no forking (multiple early dialogs), no route-set
// processing beyond storing Record-Route values, no offer/answer.

// DialogState is the RFC 3261 dialog state.
type DialogState int

const (
	DialogInitial    DialogState = iota // INVITE sent/received, no response yet
	DialogEarly                         // provisional response with To tag
	DialogConfirmed                     // 2xx to INVITE
	DialogTerminated                    // BYE, CANCEL, or non-2xx final
)

func (s DialogState) String() string {
	switch s {
	case DialogInitial:
		return "initial"
	case DialogEarly:
		return "early"
	case DialogConfirmed:
		return "confirmed"
	case DialogTerminated:
		return "terminated"
	}
	return "unknown"
}

// Dialog is one SIP dialog from the local endpoint's viewpoint.
type Dialog struct {
	CallID       string
	LocalTag     string
	RemoteTag    string // empty until a response/request supplies it
	LocalURI     string
	RemoteURI    string
	RemoteTarget string // Contact URI of the peer, when known
	RouteSet     []string
	State        DialogState
	LocalCSeq    int // last CSeq number we used
	RemoteCSeq   int // last CSeq number the peer used

	inviteCSeq   int
	inviteURI    string
	inviteBranch string
	mu           sync.Mutex
}

// HeaderTag extracts the tag parameter from a From/To header value.
func HeaderTag(v string) string {
	for _, part := range strings.Split(v, ";") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "tag=") {
			return strings.Trim(part[4:], "\"")
		}
	}
	return ""
}

// HeaderURI extracts the URI from a name-addr / addr-spec header value.
func HeaderURI(v string) string {
	if i := strings.Index(v, "<"); i >= 0 {
		if j := strings.Index(v[i:], ">"); j > 0 {
			return v[i+1 : i+j]
		}
	}
	uri := strings.TrimSpace(strings.Split(v, ";")[0])
	return uri
}

func parseCSeq(v string) (int, string, error) {
	parts := strings.Fields(v)
	if len(parts) != 2 {
		return 0, "", malformed("bad CSeq %q", v)
	}
	n, err := strconv.Atoi(parts[0])
	if err != nil || n < 0 {
		return 0, "", malformed("bad CSeq number %q", v)
	}
	return n, parts[1], nil
}

// NewClientDialog creates a dialog for an INVITE we are sending.
func NewClientDialog(invite *Message) (*Dialog, error) {
	if invite == nil || invite.IsResponse || invite.Method != "INVITE" {
		return nil, malformed("client dialog needs an INVITE request")
	}
	cseq, _, err := parseCSeq(invite.Header("CSeq"))
	if err != nil {
		return nil, err
	}
	d := &Dialog{
		CallID: invite.Header("Call-ID"), LocalTag: HeaderTag(invite.Header("From")),
		LocalURI: HeaderURI(invite.Header("From")), RemoteURI: HeaderURI(invite.Header("To")),
		State: DialogInitial, LocalCSeq: cseq,
		inviteCSeq: cseq, inviteURI: invite.URI,
		inviteBranch: ViaBranch(invite.Header("Via")),
	}
	if d.CallID == "" || d.LocalTag == "" {
		return nil, malformed("INVITE missing Call-ID or From tag")
	}
	return d, nil
}

// NewServerDialog creates a dialog for an INVITE we received;
// localTag is the tag we will put in To of responses.
func NewServerDialog(invite *Message, localTag string) (*Dialog, error) {
	if invite == nil || invite.IsResponse || invite.Method != "INVITE" {
		return nil, malformed("server dialog needs an INVITE request")
	}
	if localTag == "" {
		return nil, malformed("server dialog needs a local tag")
	}
	cseq, _, err := parseCSeq(invite.Header("CSeq"))
	if err != nil {
		return nil, err
	}
	d := &Dialog{
		CallID: invite.Header("Call-ID"), LocalTag: localTag,
		RemoteTag: HeaderTag(invite.Header("From")),
		LocalURI:  HeaderURI(invite.Header("To")), RemoteURI: HeaderURI(invite.Header("From")),
		RemoteTarget: HeaderURI(invite.Header("Contact")),
		State:        DialogInitial, RemoteCSeq: cseq,
		inviteCSeq: cseq, inviteURI: invite.URI,
		inviteBranch: ViaBranch(invite.Header("Via")),
	}
	if d.CallID == "" || d.RemoteTag == "" {
		return nil, malformed("INVITE missing Call-ID or From tag")
	}
	d.RouteSet = append(d.RouteSet, invite.Headers["Record-Route"]...)
	return d, nil
}

// ID is the dialog identifier (Call-ID + local tag + remote tag).
func (d *Dialog) ID() string {
	return d.CallID + ":" + d.LocalTag + ":" + d.RemoteTag
}

func (d *Dialog) checkCallID(m *Message) error {
	if m.Header("Call-ID") != d.CallID {
		return malformed("Call-ID %q does not match dialog %q", m.Header("Call-ID"), d.CallID)
	}
	return nil
}

// HandleResponse advances the dialog on a response to our INVITE:
// 101–199 with To tag → early; 2xx → confirmed; 3xx–6xx →
// terminated. 100 Trying does not create a dialog (state unchanged).
func (d *Dialog) HandleResponse(resp *Message) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if resp == nil || !resp.IsResponse {
		return malformed("HandleResponse needs a response")
	}
	if err := d.checkCallID(resp); err != nil {
		return err
	}
	if d.State == DialogTerminated {
		return malformed("response for terminated dialog")
	}
	_, method, err := parseCSeq(resp.Header("CSeq"))
	if err != nil {
		return err
	}
	if method != "INVITE" {
		return nil // response to BYE etc.: no dialog transition here
	}
	if tag := HeaderTag(resp.Header("To")); tag != "" {
		if d.RemoteTag != "" && d.RemoteTag != tag {
			return malformed("To tag %q does not match dialog remote tag %q", tag, d.RemoteTag)
		}
		d.RemoteTag = tag
	}
	if contact := resp.Header("Contact"); contact != "" {
		d.RemoteTarget = HeaderURI(contact)
	}
	for _, rr := range resp.Headers["Record-Route"] {
		found := false
		for _, existing := range d.RouteSet {
			if existing == rr {
				found = true
			}
		}
		if !found {
			d.RouteSet = append(d.RouteSet, rr)
		}
	}
	switch {
	case resp.StatusCode == 100:
		// no transition
	case resp.StatusCode < 200:
		if d.State == DialogInitial && d.RemoteTag != "" {
			d.State = DialogEarly
		}
	case resp.StatusCode < 300:
		d.State = DialogConfirmed
	default:
		d.State = DialogTerminated
	}
	return nil
}

// HandleRequest advances the dialog on an in-dialog (or
// dialog-creating) request from the peer: ACK keeps confirmed, BYE
// terminates (from early/confirmed), CANCEL terminates an
// initial/early dialog, re-INVITE keeps confirmed. Requests that
// don't fit the state are errors.
func (d *Dialog) HandleRequest(req *Message) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if req == nil || req.IsResponse {
		return malformed("HandleRequest needs a request")
	}
	if err := d.checkCallID(req); err != nil {
		return err
	}
	cseq, method, err := parseCSeq(req.Header("CSeq"))
	if err != nil {
		return err
	}
	if method != req.Method {
		return malformed("CSeq method %q != request method %q", method, req.Method)
	}
	if cseq > d.RemoteCSeq {
		d.RemoteCSeq = cseq
	}
	switch req.Method {
	case "ACK":
		if d.State != DialogConfirmed && d.State != DialogTerminated {
			return malformed("ACK in %s dialog", d.State)
		}
		// ACK for 2xx: stays confirmed. ACK for non-2xx final:
		// dialog already terminated; both are accepted.
	case "BYE":
		if d.State != DialogEarly && d.State != DialogConfirmed {
			return malformed("BYE in %s dialog", d.State)
		}
		d.State = DialogTerminated
	case "CANCEL":
		if d.State != DialogInitial && d.State != DialogEarly {
			return malformed("CANCEL in %s dialog", d.State)
		}
		d.State = DialogTerminated
	case "INVITE":
		if d.State != DialogConfirmed {
			return malformed("re-INVITE in %s dialog", d.State)
		}
		// stays confirmed
	default:
		if d.State == DialogTerminated {
			return malformed("%s in terminated dialog", req.Method)
		}
	}
	return nil
}

func (d *Dialog) buildRequestLocked(method string, cseq int, branch string) *Message {
	uri := d.RemoteTarget
	if uri == "" {
		uri = d.inviteURI
	}
	if uri == "" {
		uri = d.RemoteURI
	}
	m := &Message{Method: method, URI: uri, Version: "SIP/2.0", Headers: map[string][]string{}}
	if branch == "" {
		branch = fmt.Sprintf("z9hG4bK-sutra-%s-%d", method, cseq)
	}
	m.SetHeader("Via", "SIP/2.0/UDP sutra.invalid;branch="+branch)
	from := "<" + d.LocalURI + ">;tag=" + d.LocalTag
	to := "<" + d.RemoteURI + ">"
	if d.RemoteTag != "" {
		to += ";tag=" + d.RemoteTag
	}
	m.SetHeader("From", from)
	m.SetHeader("To", to)
	m.SetHeader("Call-ID", d.CallID)
	m.SetHeader("CSeq", fmt.Sprintf("%d %s", cseq, method))
	m.SetHeader("Max-Forwards", "70")
	return m
}

// BuildACK builds the ACK for a 2xx to our INVITE (same CSeq number,
// new branch — a separate transaction). Dialog must be confirmed.
func (d *Dialog) BuildACK() (*Message, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.State != DialogConfirmed {
		return nil, malformed("ACK for %s dialog (want confirmed)", d.State)
	}
	return d.buildRequestLocked("ACK", d.inviteCSeq, ""), nil
}

// BuildBYE builds a BYE with the next local CSeq and terminates the
// dialog locally.
func (d *Dialog) BuildBYE() (*Message, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.State != DialogEarly && d.State != DialogConfirmed {
		return nil, malformed("BYE in %s dialog", d.State)
	}
	d.LocalCSeq++
	if d.LocalCSeq <= d.inviteCSeq {
		d.LocalCSeq = d.inviteCSeq + 1
	}
	m := d.buildRequestLocked("BYE", d.LocalCSeq, "")
	d.State = DialogTerminated
	return m, nil
}

// BuildCANCEL builds a CANCEL for our pending INVITE: same CSeq
// number and same Via branch as the INVITE (RFC 3261 §9.1), and
// terminates the dialog locally.
func (d *Dialog) BuildCANCEL() (*Message, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.State != DialogInitial && d.State != DialogEarly {
		return nil, malformed("CANCEL in %s dialog", d.State)
	}
	m := d.buildRequestLocked("CANCEL", d.inviteCSeq, d.inviteBranch)
	m.URI = d.inviteURI
	d.State = DialogTerminated
	return m, nil
}

// --- Via / transaction matching ---

// Via is one parsed Via header value (first entry if comma-joined).
type Via struct {
	Protocol string // e.g. "SIP/2.0/UDP"
	SentBy   string // host[:port]
	Branch   string
	Params   map[string]string
}

// ParseVia parses the topmost Via value.
func ParseVia(v string) (*Via, error) {
	first := strings.TrimSpace(strings.Split(v, ",")[0])
	parts := strings.Split(first, ";")
	head := strings.Fields(strings.TrimSpace(parts[0]))
	if len(head) != 2 {
		return nil, malformed("bad Via %q", v)
	}
	via := &Via{Protocol: head[0], SentBy: head[1], Params: map[string]string{}}
	for _, p := range parts[1:] {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if i := strings.Index(p, "="); i > 0 {
			via.Params[strings.ToLower(p[:i])] = strings.Trim(p[i+1:], "\"")
		} else {
			via.Params[strings.ToLower(p)] = ""
		}
	}
	via.Branch = via.Params["branch"]
	return via, nil
}

// ViaBranch returns the branch parameter of a Via header value, or "".
func ViaBranch(v string) string {
	via, err := ParseVia(v)
	if err != nil {
		return ""
	}
	return via.Branch
}

// MagicCookie prefixes RFC 3261 branch values.
const MagicCookie = "z9hG4bK"

// TransactionKey identifies a transaction by Via branch + method.
// ACK for a non-2xx response belongs to the INVITE transaction, so
// ACK keys normalize to INVITE; CANCEL is its own transaction even
// though it reuses the INVITE branch.
type TransactionKey struct {
	Branch string
	Method string
}

func (k TransactionKey) String() string { return k.Branch + "/" + k.Method }

// TransactionKeyOf derives the key for a request or response.
// Responses take the method from CSeq. A branch without the magic
// cookie is rejected (pre-RFC3261 matching is out of subset).
func TransactionKeyOf(m *Message) (TransactionKey, error) {
	if m == nil {
		return TransactionKey{}, malformed("nil message")
	}
	branch := ViaBranch(m.Header("Via"))
	if branch == "" {
		return TransactionKey{}, malformed("message without Via branch")
	}
	if !strings.HasPrefix(branch, MagicCookie) {
		return TransactionKey{}, malformed("Via branch %q lacks magic cookie", branch)
	}
	method := m.Method
	if m.IsResponse {
		_, cseqMethod, err := parseCSeq(m.Header("CSeq"))
		if err != nil {
			return TransactionKey{}, err
		}
		method = cseqMethod
	}
	if method == "ACK" {
		method = "INVITE"
	}
	if method == "" {
		return TransactionKey{}, malformed("message without method")
	}
	return TransactionKey{Branch: branch, Method: method}, nil
}

// MatchesTransaction reports whether resp belongs to the transaction
// started by req (same branch, CSeq method matches — ACK/CANCEL
// rules per TransactionKeyOf).
func MatchesTransaction(req, resp *Message) bool {
	rk, err1 := TransactionKeyOf(req)
	sk, err2 := TransactionKeyOf(resp)
	return err1 == nil && err2 == nil && rk == sk
}

// TransactionTable tracks in-flight transactions for retransmission
// detection / response matching. Safe for concurrent use.
type TransactionTable struct {
	mu   sync.Mutex
	seen map[TransactionKey]*Message
}

// NewTransactionTable returns an empty table.
func NewTransactionTable() *TransactionTable {
	return &TransactionTable{seen: map[TransactionKey]*Message{}}
}

// Register records a request; duplicate=true (with the original
// message) if this transaction was already registered — i.e. a
// retransmission.
func (t *TransactionTable) Register(req *Message) (key TransactionKey, duplicate bool, err error) {
	key, err = TransactionKeyOf(req)
	if err != nil {
		return key, false, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.seen[key]; ok {
		return key, true, nil
	}
	t.seen[key] = req
	return key, false, nil
}

// Match returns the registered request a message (response, ACK, or
// retransmitted request) belongs to.
func (t *TransactionTable) Match(m *Message) (*Message, bool) {
	key, err := TransactionKeyOf(m)
	if err != nil {
		return nil, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	req, ok := t.seen[key]
	return req, ok
}

// Remove drops a transaction (e.g. after final response + ACK).
func (t *TransactionTable) Remove(key TransactionKey) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.seen, key)
}

// Len is the number of tracked transactions.
func (t *TransactionTable) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.seen)
}
