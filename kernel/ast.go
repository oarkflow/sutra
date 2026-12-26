package kernel

import "strings"

// FieldDef is one typed field inside a message block.
type FieldDef struct {
	Name       string
	Type       string // wire type as written, e.g. u16be, string, bytes, enum
	Constraint string // e.g. "in 1..125", "[length-2]", "/rest"
	Optional   bool
	Repeated   bool
}

// MessageDef is a parsed `message name { field x { wire ... } }` block
// (legacy `fields [...]` list form parses to the same shape).
type MessageDef struct {
	Name   string
	Fields []FieldDef
	Raw    string // canonical rendering: "name { field: wire, ... }"
}

// Transition is one session state-machine edge.
type Transition struct {
	From   string
	Event  string
	Args   string
	To     string
	Action string
}

// SessionDef is a parsed session block.
type SessionDef struct {
	States      []string
	Transitions []Transition
}

// ErrorDef is one canonical -> wire error mapping.
type ErrorDef struct {
	Name string
	Wire string
}

// MapDef is one parsed map block (legacy: mapping): wire operation ->
// capability target.
type MapDef struct {
	Wire   string
	Target string
	Args   string
}

// KnobDef is a configurable parameter with its default: from an
// `option name { type ... default ... }` block or a compliance entry.
type KnobDef struct {
	Name    string
	Type    string
	Default string
	Source  string // "option" or "compliance"
}

// AST is the typed form of a definition, built from the
// github.com/oarkflow/bcl compiled (Normalized) document by
// ParseDefinition. Every plane is interpreted, not just extracted as text.
type AST struct {
	Recipe     string
	Messages   []MessageDef
	Session    SessionDef
	Errors     []ErrorDef
	Maps       []MapDef
	Compliance map[string]string
	Knobs      []KnobDef
}

// Shape classifies a definition into a generatable recipe shape, or ""
// when no working adapter can be generated (native/hand-written path).
func (a *AST) Shape(framing string) string {
	f := strings.ToLower(framing)
	switch a.Recipe {
	case "line_commands", "length_prefixed_rpc", "tlv_datagram",
		"binary_tlv_rpc", "pubsub_topic", "datagram_request_reply",
		"stream_session":
		return a.Recipe
	}
	switch {
	case strings.Contains(f, "binary_tlv"):
		return "binary_tlv_rpc"
	case strings.Contains(f, "pubsub_topic"):
		return "pubsub_topic"
	case strings.Contains(f, "datagram_request_reply"):
		return "datagram_request_reply"
	case strings.Contains(f, "stream_session"):
		return "stream_session"
	case strings.Contains(f, "length_prefixed"):
		return "length_prefixed_rpc"
	case strings.Contains(f, "tlv"):
		return "tlv_datagram"
	case strings.Contains(f, "line"):
		return "line_commands"
	}
	return ""
}
