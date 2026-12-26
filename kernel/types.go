// Package kernel is the protocol-agnostic core of Sutra: the canonical
// Interaction model, handler/middleware contracts, definition parsing and
// validation, state machines, framing helpers, and compliance checks.
// Every protocol adapter translates wire bytes to Interactions and back;
// application handlers never see wire bytes.
package kernel

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Kind is the interaction pattern a wire operation maps onto.
type Kind string

const (
	KindRequestReply Kind = "request_reply"
	KindDatagram     Kind = "datagram"
	KindStream       Kind = "stream"
	KindPubSub       Kind = "pubsub"
	KindTransaction  Kind = "transaction"
	KindSession      Kind = "session"
	KindMediaFlow    Kind = "media_flow"
	KindControl      Kind = "control"
	KindWatch        Kind = "watch"
	KindLease        Kind = "lease"
)

// Interaction is one canonical unit of work from any wire.
type Interaction struct {
	ID        string
	Protocol  string
	Kind      Kind
	Operation string // canonical verb, e.g. "kv.get", "pubsub.publish"
	Target    string // path / topic / key / register / route
	Principal string // authenticated identity from the security plane
	Metadata  map[string]string
	Args      []string
	Body      []byte
	Deadline  time.Time
}

// Reply is the canonical answer; adapters map it to wire errors/formats.
type Reply struct {
	Status   int // HTTP-like status used for canonical error mapping
	Metadata map[string]string
	Args     []string
	Body     []byte
}

// Handler processes interactions. Implemented once by the application,
// served over every wire.
type Handler interface {
	Handle(ctx context.Context, in *Interaction) (*Reply, error)
}

// HandlerFunc adapts a function to Handler.
type HandlerFunc func(ctx context.Context, in *Interaction) (*Reply, error)

func (f HandlerFunc) Handle(ctx context.Context, in *Interaction) (*Reply, error) {
	return f(ctx, in)
}

// Middleware wraps a Handler (auth, logging, rate limiting, ...).
type Middleware func(Handler) Handler

// Chain applies middlewares outermost-first.
func Chain(h Handler, mws ...Middleware) Handler {
	for i := len(mws) - 1; i >= 0; i-- {
		h = mws[i](h)
	}
	return h
}

// Error is a canonical protocol error with a stable code.
type Error struct {
	Code    string
	Message string
	Status  int
}

func (e *Error) Error() string { return fmt.Sprintf("%s: %s", e.Code, e.Message) }

var (
	ErrUnknownOperation = &Error{Code: "unknown_operation", Message: "unknown operation", Status: 400}
	ErrNotFound         = &Error{Code: "not_found", Message: "not found", Status: 404}
	ErrUnauthorized     = &Error{Code: "unauthorized", Message: "unauthorized", Status: 401}
	ErrMalformed        = &Error{Code: "malformed", Message: "malformed message", Status: 400}
	ErrTooLarge         = &Error{Code: "too_large", Message: "message too large", Status: 413}
	ErrNativeCore       = errors.New("sutra: native core required for this protocol; see docs/limitations.md")
)

// Definition is a parsed BCL protocol definition (the nine planes).
type Definition struct {
	Name        string
	Version     string
	Bearer      string
	Security    string
	Framing     string
	Tier        string
	Oracle      string
	Maps        []string
	Messages    []string // message block headers, e.g. "request { method: token, ... }"
	Sessions    []string // session/state lines
	Errors      []string // error mapping lines
	Reliability string
	Compliance  string
	Recipe      string // declared recipe, if any
	AST         *AST   // typed grammar parse (messages/session/errors/knobs)
	Raw         string
}

// OKReply is a convenience constructor.
func OKReply(body []byte) *Reply { return &Reply{Status: 200, Body: body} }

// TextReply is a convenience constructor.
func TextReply(s string) *Reply { return &Reply{Status: 200, Body: []byte(s)} }
