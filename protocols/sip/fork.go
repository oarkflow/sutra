package sip

// INVITE forking proxy subset (RFC 3261 §16.6/§16.7): parallel and
// sequential forking to the registered contacts of an AOR, first 200
// OK wins, remaining branches are CANCELled. The transport is a
// caller-supplied function so the fork logic is testable without
// sockets and works over any bearer the caller provides.
//
// Honest limits: the transport returns one final response per branch
// (provisional 1xx responses are not relayed to the caller), there is
// no retransmission/transaction timer layer (the transport owns
// timeouts and should return a 408 response or an error on expiry),
// no Record-Route/Route header processing beyond adding a Via, and
// response aggregation follows a simplified "best response" choice
// (2xx > 6xx > 5xx > 4xx > 3xx, lowest code within a class).

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// ForkMode selects parallel or sequential forking.
type ForkMode int

const (
	// ForkParallel sends the INVITE to all contacts at once.
	ForkParallel ForkMode = iota
	// ForkSequential tries contacts one at a time, highest q first,
	// stopping at the first 200 OK.
	ForkSequential
)

// BranchTransport delivers one branch INVITE and returns its final
// response. When cancel is closed the branch has lost the fork: the
// transport should send a CANCEL for req (BuildCANCELFor builds it)
// and return promptly, typically with the resulting 487 response.
// Returning an error is treated as a 503 branch failure.
type BranchTransport func(ctx context.Context, req *Message, cancel <-chan struct{}) (*Message, error)

// Forker forks INVITEs to registered contacts.
type Forker struct {
	Registrar *Registrar
	Transport BranchTransport
	// Mode defaults to ForkParallel.
	Mode ForkMode
	// ViaHost is the sent-by placed in the branch Via header;
	// default "sutra.invalid".
	ViaHost string
	// OnCancel, if set, is called with the CANCEL request for each
	// branch cancelled after another branch won. The transport also
	// sees its cancel channel close; OnCancel exists so callers can
	// observe/record the CANCELs (the transport remains responsible
	// for actually sending them, or may rely on this hook to do so
	// when its own send path is separate).
	OnCancel func(cancel *Message)

	mu     sync.Mutex
	branch int
}

// BranchResult is the outcome of one forked branch.
type BranchResult struct {
	Contact   string
	Request   *Message // branch INVITE as sent
	Response  *Message // final response, nil on transport error
	Err       error
	Cancelled bool // CANCEL was sent because another branch won
}

// ForkResult is the aggregated outcome of a fork.
type ForkResult struct {
	// Winner is the first 200 OK response, or nil if no branch
	// succeeded. WinnerContact is the contact that produced it.
	Winner        *Message
	WinnerContact string
	// Best is the response to relay upstream when there is no
	// winner (nil when there were no contacts at all).
	Best     *Message
	Branches []BranchResult
}

// cloneMessage deep-copies a message (headers and body).
func cloneMessage(m *Message) *Message {
	out := *m
	out.Headers = make(map[string][]string, len(m.Headers))
	for k, v := range m.Headers {
		out.Headers[k] = append([]string(nil), v...)
	}
	out.Order = append([]string(nil), m.Order...)
	out.Body = append([]byte(nil), m.Body...)
	return &out
}

func (f *Forker) nextBranch() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.branch++
	return fmt.Sprintf("%s-fork-%d", MagicCookie, f.branch)
}

// branchRequest clones invite for one contact: Request-URI rewritten
// to the contact, a fresh Via branch prepended, Max-Forwards
// decremented (added as 70 when absent).
func (f *Forker) branchRequest(invite *Message, contact string) *Message {
	req := cloneMessage(invite)
	req.URI = contact
	host := f.ViaHost
	if host == "" {
		host = "sutra.invalid"
	}
	via := "SIP/2.0/UDP " + host + ";branch=" + f.nextBranch()
	if _, ok := req.Headers["Via"]; !ok {
		req.Order = append([]string{"Via"}, req.Order...)
	}
	req.Headers["Via"] = append([]string{via}, req.Headers["Via"]...)
	mf := 70
	if v := invite.Header("Max-Forwards"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			mf = n - 1
		}
	}
	if mf < 0 {
		mf = 0
	}
	req.SetHeader("Max-Forwards", strconv.Itoa(mf))
	return req
}

// BuildCANCELFor builds the CANCEL for a branch INVITE: same
// Request-URI, Call-ID, From, To and numeric CSeq, top Via copied so
// the branch matches the INVITE transaction (RFC 3261 §9.1).
func BuildCANCELFor(invite *Message) *Message {
	cancel := &Message{Method: "CANCEL", URI: invite.URI, Version: "SIP/2.0",
		Headers: map[string][]string{}}
	if vias := invite.Headers["Via"]; len(vias) > 0 {
		cancel.SetHeader("Via", vias[0])
	}
	for _, name := range []string{"From", "To", "Call-ID", "Route"} {
		for _, v := range invite.Headers[name] {
			if _, ok := cancel.Headers[name]; !ok {
				cancel.Order = append(cancel.Order, name)
			}
			cancel.Headers[name] = append(cancel.Headers[name], v)
		}
	}
	if n, _, err := parseCSeq(invite.Header("CSeq")); err == nil {
		cancel.SetHeader("CSeq", fmt.Sprintf("%d CANCEL", n))
	}
	cancel.SetHeader("Max-Forwards", "70")
	return cancel
}

// ForkInvite forks invite to every live contact registered for aor
// (the To URI when aor is empty). A 404 result (no branches) is
// returned when the AOR has no live bindings; a 483 when
// Max-Forwards is already 0.
func (f *Forker) ForkInvite(ctx context.Context, invite *Message, aor string) *ForkResult {
	if invite == nil || invite.IsResponse || invite.Method != "INVITE" {
		return &ForkResult{Best: nil}
	}
	if v := invite.Header("Max-Forwards"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n <= 0 {
			return &ForkResult{Best: BuildResponse(invite, 483, nil, "")}
		}
	}
	if aor == "" {
		aor = HeaderURI(invite.Header("To"))
	}
	if aor == "" {
		aor = invite.URI
	}
	var bindings []ContactBinding
	if f.Registrar != nil {
		bindings = f.Registrar.Lookup(aor)
	}
	if len(bindings) == 0 {
		return &ForkResult{Best: BuildResponse(invite, 404, nil, "")}
	}
	// Lookup is already q-sorted; sort again defensively for
	// sequential mode determinism.
	sort.Slice(bindings, func(i, j int) bool {
		if bindings[i].Q != bindings[j].Q {
			return bindings[i].Q > bindings[j].Q
		}
		return bindings[i].Contact < bindings[j].Contact
	})
	if f.Mode == ForkSequential {
		return f.forkSequential(ctx, invite, bindings)
	}
	return f.forkParallel(ctx, invite, bindings)
}

func (f *Forker) forkSequential(ctx context.Context, invite *Message, bindings []ContactBinding) *ForkResult {
	res := &ForkResult{}
	for _, b := range bindings {
		req := f.branchRequest(invite, b.Contact)
		resp, err := f.Transport(ctx, req, nil)
		br := BranchResult{Contact: b.Contact, Request: req, Response: resp, Err: err}
		res.Branches = append(res.Branches, br)
		if resp != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
			res.Winner, res.WinnerContact, res.Best = resp, b.Contact, resp
			return res
		}
		if resp != nil && resp.StatusCode >= 600 {
			// 6xx is a global failure: do not try further contacts
			// (RFC 3261 §16.7).
			break
		}
	}
	res.Best = bestResponse(res.Branches)
	return res
}

func (f *Forker) forkParallel(ctx context.Context, invite *Message, bindings []ContactBinding) *ForkResult {
	type outcome struct {
		idx  int
		resp *Message
		err  error
	}
	res := &ForkResult{Branches: make([]BranchResult, len(bindings))}
	cancels := make([]chan struct{}, len(bindings))
	outcomes := make(chan outcome, len(bindings))
	for i, b := range bindings {
		req := f.branchRequest(invite, b.Contact)
		res.Branches[i] = BranchResult{Contact: b.Contact, Request: req}
		cancels[i] = make(chan struct{})
		go func(idx int, req *Message, cancel chan struct{}) {
			resp, err := f.Transport(ctx, req, cancel)
			outcomes <- outcome{idx, resp, err}
		}(i, req, cancels[i])
	}
	remaining := len(bindings)
	cancelled := make([]bool, len(bindings))
	for remaining > 0 {
		oc := <-outcomes
		remaining--
		res.Branches[oc.idx].Response = oc.resp
		res.Branches[oc.idx].Err = oc.err
		if res.Winner == nil && oc.resp != nil &&
			oc.resp.StatusCode >= 200 && oc.resp.StatusCode < 300 {
			res.Winner = oc.resp
			res.WinnerContact = res.Branches[oc.idx].Contact
			res.Best = oc.resp
			// First 200 wins: CANCEL every branch still in flight.
			for j := range bindings {
				if j != oc.idx && res.Branches[j].Response == nil &&
					res.Branches[j].Err == nil && !cancelled[j] {
					cancelled[j] = true
					res.Branches[j].Cancelled = true
					close(cancels[j])
					if f.OnCancel != nil {
						f.OnCancel(BuildCANCELFor(res.Branches[j].Request))
					}
				}
			}
		}
	}
	if res.Winner == nil {
		res.Best = bestResponse(res.Branches)
	}
	return res
}

// bestResponse picks the failure response to relay upstream:
// 6xx beats 5xx beats 4xx beats 3xx; lowest code within the class.
// Transport errors count as 503 when nothing else exists.
func bestResponse(branches []BranchResult) *Message {
	rank := func(code int) int {
		switch {
		case code >= 600:
			return 4
		case code >= 500:
			return 3
		case code >= 400:
			return 2
		case code >= 300:
			return 1
		}
		return 0
	}
	var best *Message
	for _, br := range branches {
		if br.Response == nil {
			continue
		}
		if best == nil || rank(br.Response.StatusCode) > rank(best.StatusCode) ||
			(rank(br.Response.StatusCode) == rank(best.StatusCode) &&
				br.Response.StatusCode < best.StatusCode) {
			best = br.Response
		}
	}
	if best == nil && len(branches) > 0 {
		// All branches errored at the transport: synthesize 503
		// against the first branch request.
		best = BuildResponse(branches[0].Request, 503, nil, "")
	}
	return best
}
