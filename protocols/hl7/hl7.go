// Package hl7 is an HL7 v2 MLLP subset: 0x0B ... 0x1C 0x0D framing,
// segment/field parsing (MSH-aware field numbering), original-mode
// ACK generation (AA/AE/AR), enhanced-mode accept acknowledgements
// (CA/CE/CR driven by MSH-15/MSH-16, see enhanced.go), repeating
// field/component/subcomponent access helpers, an FHS/BHS/BTS/FTS
// batch-file subset, and a server dispatching to the kernel handler
// as document.submit. In enhanced mode the server sends the accept
// ACK first (when MSH-15 requires it), then the application ACK
// (when MSH-16 requires it); otherwise a single AA/AE.
//
// A v2->FHIR JSON mapping subset (ADT A01, ORU) is in fhir.go.
// Not implemented: HL7 v3, escape sequences, character sets,
// batch acknowledgements, continuation pointers.
// Subset only, no compliance claim.
package hl7

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this adapter.
const Definition = `// tier: B; oracle: hl7v2-spec
protocol hl7 {
  version "2.5"
  bearer tcp
  security none
  framing mllp
  map message -> document.submit
  map ack -> document.ack
}`

// MLLP framing bytes.
const (
	StartByte = 0x0B // VT
	EndByte1  = 0x1C // FS
	EndByte2  = 0x0D // CR
)

// MaxMessageSize bounds one MLLP frame.
const MaxMessageSize = 1 << 20

// Segment is one HL7 segment: name plus raw fields (Fields[0] is the name).
type Segment struct {
	Name   string
	Fields []string
}

// Message is a parsed HL7 message.
type Message struct {
	Segments []Segment
}

// Parse splits on CR (tolerating LF/CRLF) and '|' field separators.
func Parse(raw string) (*Message, error) {
	raw = strings.Trim(raw, "\x0b\x1c\r\n")
	if raw == "" {
		return nil, fmt.Errorf("hl7: empty message: %w", kernel.ErrMalformed)
	}
	lines := strings.FieldsFunc(raw, func(r rune) bool { return r == '\r' || r == '\n' })
	m := &Message{}
	for _, line := range lines {
		if len(line) < 3 {
			return nil, fmt.Errorf("hl7: segment too short %q: %w", line, kernel.ErrMalformed)
		}
		fields := strings.Split(line, "|")
		m.Segments = append(m.Segments, Segment{Name: fields[0], Fields: fields})
	}
	if len(m.Segments) == 0 || m.Segments[0].Name != "MSH" {
		return nil, fmt.Errorf("hl7: message must start with MSH: %w", kernel.ErrMalformed)
	}
	return m, nil
}

// Get returns segment.field using HL7 1-based numbering. MSH-1 is "|",
// MSH-2 the encoding characters, so MSH numbering is offset by one
// relative to other segments (PID-3 is the third field after the name).
func (m *Message) Get(segment string, field int) string {
	for _, s := range m.Segments {
		if s.Name != segment {
			continue
		}
		if segment == "MSH" {
			if field == 1 {
				return "|"
			}
			if field-1 < len(s.Fields) && field >= 2 {
				return s.Fields[field-1]
			}
			return ""
		}
		if field >= 1 && field < len(s.Fields) {
			return s.Fields[field]
		}
		return ""
	}
	return ""
}

// MessageType returns MSH-9 (e.g. "ADT^A01").
func (m *Message) MessageType() string { return m.Get("MSH", 9) }

// ControlID returns MSH-10.
func (m *Message) ControlID() string { return m.Get("MSH", 10) }

// BuildACK builds an ACK for orig with MSA code AA/AE/AR, swapping
// sending/receiving application and facility (MSH-3/4 <-> MSH-5/6).
func BuildACK(orig *Message, code, text string) string {
	ts := time.Now().Format("20060102150405")
	ackID := orig.ControlID() + "-ACK"
	if orig.ControlID() == "" {
		ackID = "ACK" + ts
	}
	version := orig.Get("MSH", 12)
	if version == "" {
		version = "2.5"
	}
	msh := strings.Join([]string{
		"MSH", `^~\&`,
		orig.Get("MSH", 5), orig.Get("MSH", 6),
		orig.Get("MSH", 3), orig.Get("MSH", 4),
		ts, "", "ACK", ackID, "P", version,
	}, "|")
	msa := "MSA|" + code + "|" + orig.ControlID()
	if text != "" {
		msa += "|" + strings.ReplaceAll(text, "|", " ")
	}
	return msh + "\r" + msa + "\r"
}

// Frame wraps a message in MLLP framing.
func Frame(msg string) []byte {
	out := make([]byte, 0, len(msg)+3)
	out = append(out, StartByte)
	out = append(out, msg...)
	return append(out, EndByte1, EndByte2)
}

// ReadFrame reads one MLLP frame and returns the inner message.
func ReadFrame(r *bufio.Reader) (string, error) {
	b, err := r.ReadByte()
	if err != nil {
		return "", err
	}
	if b != StartByte {
		return "", fmt.Errorf("hl7: expected MLLP start 0x0B, got 0x%02x: %w", b, kernel.ErrMalformed)
	}
	var sb strings.Builder
	for {
		c, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		if c == EndByte1 {
			c2, err := r.ReadByte()
			if err != nil {
				return "", err
			}
			if c2 != EndByte2 {
				return "", fmt.Errorf("hl7: expected CR after FS: %w", kernel.ErrMalformed)
			}
			return sb.String(), nil
		}
		sb.WriteByte(c)
		if sb.Len() > MaxMessageSize {
			return "", fmt.Errorf("hl7: message too large: %w", kernel.ErrTooLarge)
		}
	}
}

// Serve binds addr and serves MLLP in a goroutine.
func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveConn(c, h)
		}
	}()
	return ln, nil
}

func serveConn(c net.Conn, h kernel.Handler) {
	defer c.Close()
	r := bufio.NewReader(c)
	for {
		raw, err := ReadFrame(r)
		if err != nil {
			return
		}
		msg, perr := Parse(raw)
		if perr != nil {
			// Generic AE with no original to reference.
			ack := "MSH|^~\\&|||||" + time.Now().Format("20060102150405") + "||ACK|ACK|P|2.5\rMSA|AE||malformed message\r"
			if _, err := c.Write(Frame(ack)); err != nil {
				return
			}
			continue
		}
		// Enhanced mode: commit-accept first if MSH-15 requires it.
		if msg.ShouldSendAcceptAck(AckCommitAccept) {
			ca, _ := BuildEnhancedACK(msg, AckCommitAccept, "")
			if _, err := c.Write(Frame(ca)); err != nil {
				return
			}
		}
		code, text := "AA", ""
		if h != nil {
			_, err := h.Handle(context.Background(), &kernel.Interaction{
				Protocol: "hl7", Kind: kernel.KindRequestReply,
				Operation: "document.submit", Target: msg.MessageType(),
				Principal: msg.Get("MSH", 3),
				Metadata: map[string]string{
					"message_type": msg.MessageType(),
					"control_id":   msg.ControlID(),
					"sending_app":  msg.Get("MSH", 3),
					"sending_fac":  msg.Get("MSH", 4),
				},
				Body: []byte(raw),
			})
			if err != nil {
				code, text = "AE", err.Error()
			}
		}
		if msg.ShouldSendApplicationAck(code) {
			if _, err := c.Write(Frame(BuildACK(msg, code, text))); err != nil {
				return
			}
		}
	}
}

// Send is a minimal MLLP client: send one message, return the ACK text.
func Send(addr, msg string) (string, error) {
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(Frame(msg)); err != nil {
		return "", err
	}
	ack, err := ReadFrame(bufio.NewReader(c))
	if err != nil && err != io.EOF {
		return "", err
	}
	return ack, err
}
