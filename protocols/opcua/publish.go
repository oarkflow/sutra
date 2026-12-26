package opcua

// Publish long-poll subset (OPC UA Part 4 §5.12.2): Publish
// requests queue FIFO on the server; the head of the queue waits
// until a data change or event is available, the keep-alive
// interval elapses (empty keep-alive response), or the caller's
// timeout expires (also a keep-alive response in this subset —
// real stacks return Bad_Timeout only when the request timeout
// hint is exceeded with no subscription activity; documented
// simplification). Value changes (SetNode, Write), raised events
// and new monitored items wake the queue.
//
// HandleChunk answers Publish immediately unless
// SetPublishLongPoll is configured, in which case MSG Publish
// requests block in the queue for up to that duration (bounded by
// the request TimeoutHint when set). Publish() exposes the same
// queue directly for in-process callers.
//
// Honest limits: subscriptions are server-global (not per-session),
// there is no retransmission queue / Republish service, no
// subscription lifetime expiry, and keep-alive counting is a plain
// interval rather than MaxKeepAliveCount × publishing interval.

import (
	"sort"
	"time"
)

// SetPublishLongPoll makes HandleChunk block Publish requests for
// up to d waiting for notifications (0 = answer immediately, the
// default). SetPublishKeepAlive caps a single wait at the
// keep-alive interval, returning an empty keep-alive response when
// it elapses even if the long-poll timeout is longer.
func (s *SecureChannelServer) SetPublishLongPoll(d time.Duration) {
	s.mu.Lock()
	s.publishLongPoll = d
	s.mu.Unlock()
}

// SetPublishKeepAlive sets the keep-alive interval for Publish
// waits (0 = no keep-alive cap).
func (s *SecureChannelServer) SetPublishKeepAlive(d time.Duration) {
	s.mu.Lock()
	s.publishKeepAlive = d
	s.mu.Unlock()
}

// signalPublishLocked wakes queued Publish waiters. Caller holds s.mu.
func (s *SecureChannelServer) signalPublishLocked() {
	if s.publishNotify != nil {
		close(s.publishNotify)
	}
	s.publishNotify = make(chan struct{})
}

// collectPublishLocked builds a Publish response from currently
// pending data changes and events. hasData is false for a
// keep-alive (nothing pending). Caller holds s.mu.
func (s *SecureChannelServer) collectPublishLocked(req PublishRequest) (resp PublishResponse, hasData bool) {
	resp = PublishResponse{Header: respHeader(req.Header, StatusGood)}
	if !s.sessionOK(req.Header) {
		resp.Header.ServiceResult = StatusBadSessionIDInvalid
		return resp, true // terminal answer, do not queue
	}
	for _, ack := range req.SubscriptionAcknowledgements {
		if _, ok := s.subs[ack.SubscriptionID]; ok {
			resp.Results = append(resp.Results, StatusGood)
		} else {
			resp.Results = append(resp.Results, StatusBadSubscriptionIDInvalid)
		}
	}
	ids := make([]uint32, 0, len(s.subs))
	for id := range s.subs {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	var chosen *subscription
	var changes []MonitoredItemNotification
	var events []EventNotification
	more := false
	for _, id := range ids {
		sub := s.subs[id]
		if !sub.publishingEnabled {
			continue
		}
		pending := s.sampleSubscriptionLocked(sub, chosen == nil)
		pendingEvents := s.drainEventsLocked(sub, chosen == nil)
		if len(pending) > 0 || len(pendingEvents) > 0 {
			if chosen == nil {
				chosen, changes, events = sub, pending, pendingEvents
			} else {
				more = true
			}
		}
	}
	if chosen == nil {
		if len(ids) > 0 {
			resp.SubscriptionID = ids[0]
			resp.NotificationMessage.SequenceNumber = s.subs[ids[0]].sequence + 1
		}
		resp.NotificationMessage.PublishTime = nowTicks()
		return resp, false
	}
	chosen.sequence++
	resp.SubscriptionID = chosen.id
	resp.MoreNotifications = more
	resp.NotificationMessage = NotificationMessage{
		SequenceNumber: chosen.sequence,
		PublishTime:    nowTicks(),
		MonitoredItems: changes,
		Events:         events,
	}
	return resp, true
}

// drainEventsLocked returns queued event notifications for a
// subscription; with commit=false it only peeks (for
// MoreNotifications). Caller holds s.mu.
func (s *SecureChannelServer) drainEventsLocked(sub *subscription, commit bool) []EventNotification {
	var out []EventNotification
	itemIDs := make([]uint32, 0, len(sub.items))
	for id := range sub.items {
		itemIDs = append(itemIDs, id)
	}
	sort.Slice(itemIDs, func(i, j int) bool { return itemIDs[i] < itemIDs[j] })
	for _, id := range itemIDs {
		item := sub.items[id]
		if !item.isEvent || len(item.pendingEvents) == 0 {
			continue
		}
		out = append(out, item.pendingEvents...)
		if commit {
			item.pendingEvents = nil
		}
	}
	return out
}

// Publish queues a Publish request FIFO and waits up to timeout for
// notifications (timeout <= 0 answers immediately). Only the head
// of the queue collects notifications, so concurrent Publish calls
// are answered in arrival order. The wait is also capped by the
// keep-alive interval when configured.
func (s *SecureChannelServer) Publish(req PublishRequest, timeout time.Duration) PublishResponse {
	s.mu.Lock()
	if s.publishNotify == nil {
		s.publishNotify = make(chan struct{})
	}
	s.publishSeq++
	ticket := &publishTicket{id: s.publishSeq}
	s.publishQueue = append(s.publishQueue, ticket)
	deadline := time.Time{}
	if timeout > 0 {
		deadline = time.Now().Add(timeout)
	}
	for {
		head := len(s.publishQueue) > 0 && s.publishQueue[0] == ticket
		if head {
			resp, hasData := s.collectPublishLocked(req)
			if hasData || timeout <= 0 {
				s.dequeuePublishLocked(ticket)
				s.mu.Unlock()
				return resp
			}
		}
		// Compute this wait slice: until deadline or keep-alive.
		wait := time.Duration(0)
		now := time.Now()
		if !deadline.IsZero() {
			wait = deadline.Sub(now)
			if wait <= 0 {
				resp := s.keepAliveResponseLocked(req, head)
				s.dequeuePublishLocked(ticket)
				s.mu.Unlock()
				return resp
			}
		}
		if s.publishKeepAlive > 0 && (wait == 0 || s.publishKeepAlive < wait) {
			wait = s.publishKeepAlive
		}
		notify := s.publishNotify
		s.mu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if wait > 0 {
			timer = time.NewTimer(wait)
			timerCh = timer.C
		}
		select {
		case <-notify:
		case <-timerCh:
			// Keep-alive or deadline: loop re-checks; if the
			// deadline has not passed this was a keep-alive
			// slice, so answer with a keep-alive now.
			s.mu.Lock()
			if deadline.IsZero() || time.Now().Before(deadline) {
				if s.publishKeepAlive > 0 {
					head := len(s.publishQueue) > 0 && s.publishQueue[0] == ticket
					resp := s.keepAliveResponseLocked(req, head)
					s.dequeuePublishLocked(ticket)
					s.mu.Unlock()
					if timer != nil {
						timer.Stop()
					}
					return resp
				}
			}
			s.mu.Unlock()
		}
		if timer != nil {
			timer.Stop()
		}
		s.mu.Lock()
	}
}

// publishTicket identifies one queued Publish call. The id field
// matters: pointers to empty structs may alias, which would make
// every waiter look like the queue head.
type publishTicket struct{ id uint64 }

func (s *SecureChannelServer) dequeuePublishLocked(ticket *publishTicket) {
	for i, t := range s.publishQueue {
		if t == ticket {
			s.publishQueue = append(s.publishQueue[:i], s.publishQueue[i+1:]...)
			break
		}
	}
	// Wake the next waiter so it can collect anything remaining.
	s.signalPublishLocked()
}

// PendingPublishRequests reports how many Publish calls are queued.
func (s *SecureChannelServer) PendingPublishRequests() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.publishQueue)
}

// keepAliveResponseLocked answers a timed-out Publish wait. Only
// the queue head may collect pending notifications; other waiters
// get a plain keep-alive so FIFO order is preserved. Caller holds s.mu.
func (s *SecureChannelServer) keepAliveResponseLocked(req PublishRequest, head bool) PublishResponse {
	if head {
		resp, _ := s.collectPublishLocked(req)
		return resp
	}
	resp := PublishResponse{Header: respHeader(req.Header, StatusGood)}
	if !s.sessionOK(req.Header) {
		resp.Header.ServiceResult = StatusBadSessionIDInvalid
		return resp
	}
	ids := make([]uint32, 0, len(s.subs))
	for id := range s.subs {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	if len(ids) > 0 {
		resp.SubscriptionID = ids[0]
		resp.NotificationMessage.SequenceNumber = s.subs[ids[0]].sequence + 1
	}
	resp.NotificationMessage.PublishTime = nowTicks()
	return resp
}
