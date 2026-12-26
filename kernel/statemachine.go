package kernel

import (
	"fmt"
	"sync"
)

// StateMachine is a small deterministic transition table: the runtime
// shape a compiled session definition takes. Safe for concurrent use,
// though a single session normally drives it from one goroutine.
type StateMachine struct {
	mu          sync.Mutex
	state       string
	transitions map[string]map[string]string // from -> event -> to
}

func NewStateMachine(initial string) *StateMachine {
	return &StateMachine{
		state:       initial,
		transitions: make(map[string]map[string]string),
	}
}

// Add declares that event in state from moves to state to. Re-adding the
// same (from, event) replaces the target.
func (s *StateMachine) Add(from, event, to string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.transitions[from] == nil {
		s.transitions[from] = make(map[string]string)
	}
	s.transitions[from][event] = to
}

// Fire applies event in the current state and returns the new state.
// An undeclared transition is an error and leaves the state unchanged:
// on the wire that is a protocol violation, never a silent ignore.
func (s *StateMachine) Fire(event string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	to, ok := s.transitions[s.state][event]
	if !ok {
		return s.state, fmt.Errorf("sutra: no transition for event %q in state %q", event, s.state)
	}
	s.state = to
	return s.state, nil
}

func (s *StateMachine) State() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}
