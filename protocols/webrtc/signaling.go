package webrtc

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/oarkflow/sutra/protocols/websocket"
)

// Signaling subset. WebRTC leaves signaling to the application; this
// package provides the message shape (JSON offer/answer/candidate,
// the de-facto browser convention), a Signaler interface, an
// in-memory pair for tests/in-process peers, a WebSocket client
// signaler built on protocols/websocket, and a pump that wires a
// PeerConnection to any Signaler with trickle candidates.

// SignalMessage is one signaling message. Type is "offer", "answer",
// or "candidate". SDP carries the full session description text for
// offer/answer; Candidate carries one candidate attribute value.
type SignalMessage struct {
	Type      string `json:"type"`
	SDP       string `json:"sdp,omitempty"`
	Candidate string `json:"candidate,omitempty"`
}

// Signaler transports SignalMessages to the peer.
type Signaler interface {
	Send(msg SignalMessage) error
	Recv() (SignalMessage, error)
	Close() error
}

// MemSignaler is one end of an in-memory signaling pair.
type MemSignaler struct {
	inbox chan SignalMessage
	peer  *MemSignaler
	done  chan struct{}
	once  sync.Once
}

// NewMemSignalerPair returns two connected in-memory signalers.
func NewMemSignalerPair() (*MemSignaler, *MemSignaler) {
	a := &MemSignaler{inbox: make(chan SignalMessage, 64), done: make(chan struct{})}
	b := &MemSignaler{inbox: make(chan SignalMessage, 64), done: make(chan struct{})}
	a.peer = b
	b.peer = a
	return a, b
}

func (s *MemSignaler) Send(msg SignalMessage) error {
	select {
	case s.peer.inbox <- msg:
		return nil
	case <-s.peer.done:
		return errors.New("webrtc: signaling peer closed")
	case <-s.done:
		return errors.New("webrtc: signaler closed")
	}
}

func (s *MemSignaler) Recv() (SignalMessage, error) {
	select {
	case msg := <-s.inbox:
		return msg, nil
	case <-s.done:
		return SignalMessage{}, errors.New("webrtc: signaler closed")
	}
}

func (s *MemSignaler) Close() error {
	s.once.Do(func() { close(s.done) })
	return nil
}

// WebSocketSignaler is a Signaler over a protocols/websocket client
// connection: one JSON SignalMessage per text frame. It is the
// client half; the signaling server (room/peer routing) is
// application code, as in every WebRTC deployment.
type WebSocketSignaler struct {
	client *websocket.Client
	mu     sync.Mutex
}

// DialWebSocketSignaler connects to a signaling server at addr/path.
func DialWebSocketSignaler(addr, path string) (*WebSocketSignaler, error) {
	cl, err := websocket.Dial(addr, path)
	if err != nil {
		return nil, err
	}
	return &WebSocketSignaler{client: cl}, nil
}

// NewWebSocketSignaler wraps an existing websocket client.
func NewWebSocketSignaler(cl *websocket.Client) *WebSocketSignaler {
	return &WebSocketSignaler{client: cl}
}

func (s *WebSocketSignaler) Send(msg SignalMessage) error {
	raw, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.client.Send(string(raw))
}

func (s *WebSocketSignaler) Recv() (SignalMessage, error) {
	raw, err := s.client.Recv()
	if err != nil {
		return SignalMessage{}, err
	}
	var msg SignalMessage
	if err := json.Unmarshal([]byte(raw), &msg); err != nil {
		return SignalMessage{}, fmt.Errorf("webrtc: bad signaling message: %w", err)
	}
	return msg, nil
}

func (s *WebSocketSignaler) Close() error { return s.client.Close() }

// SignalPump wires a PeerConnection to a Signaler. The initiator
// creates and sends the offer; the answerer replies with an answer
// when the offer arrives. Local ICE candidates trickle as they are
// gathered (note: CreateOffer/CreateAnswer gather synchronously in
// this subset, so candidates also appear in the SDP; trickled
// duplicates are deduplicated by the receiving agent).
//
// Run blocks receiving messages until the signaler closes or errors;
// call it on its own goroutine for both peers. onError, when set,
// receives asynchronous signaling errors.
func SignalPump(pc *PeerConnection, sig Signaler, initiator bool, onError func(error)) error {
	report := func(err error) {
		if err != nil && onError != nil {
			onError(err)
		}
	}
	// Trickle: wrap any existing OnLocalCandidate. The agent config
	// callback was fixed at construction, so instead poll-free
	// trickle is only available when the caller set
	// PeerConnectionConfig.OnLocalCandidate to forward into sig;
	// here we send already-gathered candidates after the
	// description, which covers this subset's synchronous gathering.
	sendCandidates := func() {
		for _, c := range pc.agent.LocalCandidates() {
			report(sig.Send(SignalMessage{Type: "candidate", Candidate: c.String()}))
		}
	}
	if initiator {
		offer, err := pc.CreateOffer()
		if err != nil {
			return err
		}
		if err := pc.SetLocalDescription(offer); err != nil {
			return err
		}
		if err := sig.Send(SignalMessage{Type: "offer", SDP: offer.SDP.String()}); err != nil {
			return err
		}
		sendCandidates()
	}
	for {
		msg, err := sig.Recv()
		if err != nil {
			return err
		}
		switch msg.Type {
		case "offer":
			sess, err := ParseSDP(msg.SDP)
			if err != nil {
				report(err)
				continue
			}
			if err := pc.SetRemoteDescription(&Description{Type: "offer", SDP: sess}); err != nil {
				report(err)
				continue
			}
			answer, err := pc.CreateAnswer()
			if err != nil {
				report(err)
				continue
			}
			if err := pc.SetLocalDescription(answer); err != nil {
				report(err)
				continue
			}
			if err := sig.Send(SignalMessage{Type: "answer", SDP: answer.SDP.String()}); err != nil {
				return err
			}
			sendCandidates()
		case "answer":
			sess, err := ParseSDP(msg.SDP)
			if err != nil {
				report(err)
				continue
			}
			if err := pc.SetRemoteDescription(&Description{Type: "answer", SDP: sess}); err != nil {
				report(err)
			}
		case "candidate":
			if msg.Candidate == "" {
				continue // end-of-candidates marker
			}
			report(pc.AddICECandidateString(msg.Candidate))
		default:
			report(fmt.Errorf("webrtc: unknown signaling message type %q", msg.Type))
		}
	}
}
