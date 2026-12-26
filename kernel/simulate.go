package kernel

import "fmt"

// SimStep is one virtual state-machine step.
type SimStep struct {
	Event string
	From  string
	To    string
	Err   error
}

// Simulate runs events through the definition's session state machine
// deterministically (virtual run: no network, no timers). With no events
// it fires each declared transition event once, in declaration order,
// from whatever state the machine is in — illegal ones are reported as
// step errors, not silently skipped. "any" transitions match every state.
func Simulate(d *Definition, events []string) ([]SimStep, error) {
	if d == nil || d.AST == nil {
		return nil, fmt.Errorf("sutra: definition has no session AST")
	}
	sess := d.AST.Session
	if len(sess.Transitions) == 0 {
		return nil, fmt.Errorf("sutra: definition %q declares no session transitions", d.Name)
	}
	initial := ""
	if len(sess.States) > 0 {
		initial = sess.States[0]
	} else {
		initial = sess.Transitions[0].From
	}
	if len(events) == 0 {
		seen := map[string]bool{}
		for _, tr := range sess.Transitions {
			if !seen[tr.Event] {
				seen[tr.Event] = true
				events = append(events, tr.Event)
			}
		}
	}
	state := initial
	var steps []SimStep
	for _, ev := range events {
		step := SimStep{Event: ev, From: state, To: state}
		matched := false
		for _, tr := range sess.Transitions {
			if tr.Event == ev && (tr.From == state || tr.From == "any") {
				step.To = tr.To
				state = tr.To
				matched = true
				break
			}
		}
		if !matched {
			step.Err = fmt.Errorf("no transition for event %q in state %q", ev, state)
		}
		steps = append(steps, step)
	}
	return steps, nil
}

// FuzzDefinition grammar-fuzzes the definition parser/validator/codegen
// with deterministic mutations of text. Returns panic count and how many
// mutations still parsed as valid definitions.
func FuzzDefinition(text string, rounds int) (panics, accepted int) {
	panics = FuzzBytes([]byte(text), rounds, func(b []byte) error {
		d, err := ParseDefinition(string(b))
		if err != nil {
			return err
		}
		if len(d.Validate()) == 0 {
			accepted++
		}
		_ = GenerateGo(d, "fuzzadapter")
		if d.AST != nil {
			_, _ = Simulate(d, nil)
		}
		return nil
	})
	return panics, accepted
}
