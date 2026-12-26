package smtp

import (
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Delivery Status Notifications (RFC 3461 / RFC 3464).
//
// When a transaction carries DSN parameters, this server generates a
// multipart/report DSN once the handler accepts the message
// (Action: delivered, for recipients with NOTIFY=SUCCESS) or rejects
// it / it is refused as too large (Action: failed, for recipients
// with NOTIFY=FAILURE, which is also the default when NOTIFY is
// absent). NOTIFY=NEVER suppresses the DSN for that recipient;
// NOTIFY=DELAY never fires because this subset has no queue and so
// never delays a message. RET=FULL embeds the original message,
// RET=HDRS (or no RET) embeds only its headers; ENVID and ORCPT are
// echoed as Original-Envelope-Id / Original-Recipient.
//
// The generated DSN is delivered synchronously to
// Options.DSNHandler before the final DATA/BDAT reply. There is no
// relay or MX lookup in this subset, so without a DSNHandler the
// DSN has nowhere to go and is not generated; an application that
// relays onwards can instead call BuildDSNMessage itself when a
// downstream hop fails or delays, and send the result to the
// envelope sender. No DSN is ever generated for an empty envelope
// sender (<>), to avoid notification loops. A too-large message is
// discarded as it arrives, so its DSN omits the original-message
// part.

// DSNRecipient is one recipient's delivery outcome in a DSN.
type DSNRecipient struct {
	Address string // final recipient (envelope RCPT TO)
	// OriginalRecipient is the ORCPT value as "type;address", if any.
	OriginalRecipient string
	Notify            string // NOTIFY value requested, if any
	Action            string // delivered, failed, or delayed
	Status            string // enhanced status code, e.g. 2.0.0 / 5.0.0
	Diagnostic        string // human/SMTP diagnostic text, if any
}

// DSN is a generated delivery status notification handed to
// Options.DSNHandler. Message is the complete multipart/report
// message to send to Sender; Original is the submitted message.
type DSN struct {
	Sender       string // envelope sender the DSN is addressed to
	ReportingMTA string
	EnvelopeID   string // ENVID, if supplied
	Recipients   []DSNRecipient
	Original     []byte
	Message      []byte
}

var dsnCounter atomic.Uint64

// BuildDSNMessage renders a multipart/report delivery-status
// message (RFC 3464): a human-readable part, a
// message/delivery-status part with per-message and per-recipient
// fields, and the original message (retFull) or just its headers.
// Empty Action defaults to failed; empty Status defaults from the
// action (2.0.0 delivered, 4.0.0 delayed, 5.0.0 failed). It is
// exported so relaying applications can generate DSNs for
// downstream failures/delays this server cannot see.
func BuildDSNMessage(reportingMTA, sender, envelopeID string, rcpts []DSNRecipient, original []byte, retFull bool) []byte {
	if reportingMTA == "" {
		reportingMTA = "sutra.local"
	}
	n := dsnCounter.Add(1)
	boundary := fmt.Sprintf("sutra-dsn-%d-%d", time.Now().UnixNano(), n)
	subject := "Delivery Status Notification (Failure)"
	allDelivered, anyFailed := len(rcpts) > 0, false
	for _, r := range rcpts {
		if r.Action != "delivered" {
			allDelivered = false
		}
		if r.Action == "failed" || r.Action == "" {
			anyFailed = true
		}
	}
	switch {
	case allDelivered:
		subject = "Delivery Status Notification (Success)"
	case !anyFailed:
		subject = "Delivery Status Notification (Delay)"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "From: MAILER-DAEMON@%s\r\n", headerSafe(reportingMTA))
	if sender != "" {
		fmt.Fprintf(&b, "To: %s\r\n", headerSafe(sender))
	}
	fmt.Fprintf(&b, "Subject: %s\r\n", subject)
	fmt.Fprintf(&b, "Date: %s\r\n", time.Now().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <dsn-%d@%s>\r\n", n, headerSafe(reportingMTA))
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Auto-Submitted: auto-replied (delivery-status)\r\n")
	fmt.Fprintf(&b, "Content-Type: multipart/report; report-type=delivery-status; boundary=%q\r\n", boundary)
	b.WriteString("\r\n")
	// Part 1: human-readable explanation.
	fmt.Fprintf(&b, "--%s\r\n", boundary)
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\n\r\n")
	b.WriteString("This is a delivery status notification from " + reportingMTA + ".\r\n\r\n")
	for _, r := range rcpts {
		action := r.Action
		if action == "" {
			action = "failed"
		}
		fmt.Fprintf(&b, "Delivery to %s: %s", r.Address, action)
		if r.Diagnostic != "" {
			fmt.Fprintf(&b, " (%s)", sanitize(r.Diagnostic))
		}
		b.WriteString("\r\n")
	}
	// Part 2: machine-readable delivery status.
	fmt.Fprintf(&b, "\r\n--%s\r\n", boundary)
	b.WriteString("Content-Type: message/delivery-status\r\n\r\n")
	fmt.Fprintf(&b, "Reporting-MTA: dns; %s\r\n", headerSafe(reportingMTA))
	if envelopeID != "" {
		fmt.Fprintf(&b, "Original-Envelope-Id: %s\r\n", headerSafe(envelopeID))
	}
	fmt.Fprintf(&b, "Arrival-Date: %s\r\n", time.Now().Format(time.RFC1123Z))
	for _, r := range rcpts {
		action := r.Action
		if action == "" {
			action = "failed"
		}
		status := r.Status
		if status == "" {
			switch action {
			case "delivered":
				status = "2.0.0"
			case "delayed":
				status = "4.0.0"
			default:
				status = "5.0.0"
			}
		}
		b.WriteString("\r\n")
		if r.OriginalRecipient != "" {
			fmt.Fprintf(&b, "Original-Recipient: %s\r\n", headerSafe(r.OriginalRecipient))
		}
		fmt.Fprintf(&b, "Final-Recipient: rfc822; %s\r\n", headerSafe(r.Address))
		fmt.Fprintf(&b, "Action: %s\r\n", action)
		fmt.Fprintf(&b, "Status: %s\r\n", status)
		if r.Diagnostic != "" {
			fmt.Fprintf(&b, "Diagnostic-Code: smtp; %s\r\n", sanitize(r.Diagnostic))
		}
	}
	// Part 3: original message or its headers.
	if len(original) > 0 {
		fmt.Fprintf(&b, "\r\n--%s\r\n", boundary)
		var part string
		if retFull {
			b.WriteString("Content-Type: message/rfc822\r\n\r\n")
			part = string(original)
		} else {
			b.WriteString("Content-Type: text/rfc822-headers\r\n\r\n")
			part = originalHeaders(original)
		}
		b.WriteString(part)
		if !strings.HasSuffix(part, "\r\n") {
			b.WriteString("\r\n")
		}
	}
	fmt.Fprintf(&b, "\r\n--%s--\r\n", boundary)
	return []byte(b.String())
}

// originalHeaders returns the header block of a message including
// the terminating blank line.
func originalHeaders(msg []byte) string {
	s := string(msg)
	if idx := strings.Index(s, "\r\n\r\n"); idx >= 0 {
		return s[:idx+4]
	}
	if idx := strings.Index(s, "\n\n"); idx >= 0 {
		return strings.ReplaceAll(s[:idx+2], "\n", "\r\n")
	}
	if !strings.HasSuffix(s, "\r\n") {
		s += "\r\n"
	}
	return s + "\r\n"
}

func headerSafe(s string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(s)
}

// notifyDSN generates and delivers a DSN for the current transaction
// if any recipient asked for this outcome. It must be called before
// resetTxn. Without Options.DSNHandler, or for an empty envelope
// sender, it does nothing (see the package comment in this file).
func (s *session) notifyDSN(body []byte, delivered bool, diagnostic string) {
	if s.opts.DSNHandler == nil || s.from == "" || len(s.rcpts) == 0 {
		return
	}
	var rcpts []DSNRecipient
	for i, addr := range s.rcpts {
		n := i + 1
		notify := s.meta["smtp.rcpt."+strconv.Itoa(n)+".notify"]
		want := false
		if notify == "" {
			want = !delivered // RFC 3461 default: failure (and delay)
		} else {
			for _, v := range strings.Split(notify, ",") {
				if (delivered && v == "SUCCESS") || (!delivered && v == "FAILURE") {
					want = true
				}
			}
		}
		if !want {
			continue
		}
		r := DSNRecipient{
			Address:           addr,
			OriginalRecipient: s.meta["smtp.rcpt."+strconv.Itoa(n)+".orcpt"],
			Notify:            notify,
			Diagnostic:        diagnostic,
		}
		if delivered {
			r.Action, r.Status = "delivered", "2.0.0"
		} else {
			r.Action, r.Status = "failed", "5.0.0"
		}
		rcpts = append(rcpts, r)
	}
	if len(rcpts) == 0 {
		return
	}
	dsn := &DSN{
		Sender:       s.from,
		ReportingMTA: s.opts.Hostname,
		EnvelopeID:   s.meta["smtp.envid"],
		Recipients:   rcpts,
		Original:     append([]byte(nil), body...),
	}
	dsn.Message = BuildDSNMessage(dsn.ReportingMTA, dsn.Sender, dsn.EnvelopeID,
		rcpts, body, s.meta["smtp.ret"] == "FULL")
	s.opts.DSNHandler(dsn)
}
