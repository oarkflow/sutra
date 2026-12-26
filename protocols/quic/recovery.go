package quic

import "time"

// Loss recovery and congestion control, RFC 9002 subset.
//
// Implemented: RTT estimation (§5), packet-threshold and time-threshold
// loss detection (§6.1), Probe Timeout with exponential backoff (§6.2),
// NewReno congestion control with slow start, congestion avoidance,
// recovery periods and a persistent-congestion check (Appendix B), and
// a token-bucket pacer whose rate tracks cwnd/smoothed_rtt (§7.7-ish;
// RFC 9002 recommends pacing but does not mandate an algorithm).
//
// Honest limits: one congestion controller shared across packet number
// spaces (as RFC 9002 requires), but Initial/Handshake packets are not
// gated by cwnd/pacing so the handshake flight is never stalled by a
// fresh window; they do count toward bytes-in-flight. No ECN marking
// is possible through net.PacketConn (no IP TOS access in stdlib), so
// sent packets are Not-ECT; received CE marks reported via ACK_ECN do
// trigger a congestion response. No BBR/CUBIC, no ACK-frequency
// negotiation, no spurious-loss (DSACK-style) undo.

const (
	maxDatagramSize   = 1200 // assumed path MTU payload for CC accounting
	initialWindowPkts = 10
	minWindowPkts     = 2
	packetThreshold   = 3 // RFC 9002 §6.1.1
	// timeThresholdNum/Den = 9/8 (RFC 9002 §6.1.2).
	timeThresholdNum = 9
	timeThresholdDen = 8
	initialRTT       = 333 * time.Millisecond
	granularity      = time.Millisecond
)

// rttEstimator is the RFC 9002 §5 RTT estimator.
type rttEstimator struct {
	latest    time.Duration
	minRTT    time.Duration
	smoothed  time.Duration
	rttvar    time.Duration
	hasSample bool
	// maxAckDelay is the peer's max_ack_delay transport parameter.
	maxAckDelay time.Duration
}

func newRTTEstimator() *rttEstimator {
	return &rttEstimator{
		smoothed:    initialRTT,
		rttvar:      initialRTT / 2,
		maxAckDelay: 25 * time.Millisecond,
	}
}

// update folds in one RTT sample. ackDelay is the ACK Delay field value
// already scaled by the peer's ack_delay_exponent. handshakeConfirmed
// gates ack-delay subtraction per RFC 9002 §5.3 (before confirmation
// the peer may not be applying max_ack_delay yet; we still cap the
// subtraction so adjusted_rtt >= min_rtt).
func (r *rttEstimator) update(sample, ackDelay time.Duration, handshakeConfirmed bool) {
	if sample <= 0 {
		sample = granularity
	}
	r.latest = sample
	if !r.hasSample {
		r.hasSample = true
		r.minRTT = sample
		r.smoothed = sample
		r.rttvar = sample / 2
		return
	}
	if sample < r.minRTT {
		r.minRTT = sample
	}
	adjusted := sample
	if handshakeConfirmed {
		if ackDelay > r.maxAckDelay {
			ackDelay = r.maxAckDelay
		}
		if sample-ackDelay >= r.minRTT {
			adjusted = sample - ackDelay
		}
	}
	// rttvar = 3/4*rttvar + 1/4*|smoothed-adjusted|
	diff := r.smoothed - adjusted
	if diff < 0 {
		diff = -diff
	}
	r.rttvar = 3*r.rttvar/4 + diff/4
	r.smoothed = 7*r.smoothed/8 + adjusted/8
}

// ptoPeriod is the RFC 9002 §6.2.1 probe timeout duration (without the
// exponential backoff factor).
func (r *rttEstimator) ptoPeriod() time.Duration {
	v := 4 * r.rttvar
	if v < granularity {
		v = granularity
	}
	return r.smoothed + v + r.maxAckDelay
}

// lossDelay is the time-threshold loss delay (RFC 9002 §6.1.2):
// 9/8 * max(latest_rtt, smoothed_rtt), at least the granularity.
func (r *rttEstimator) lossDelay() time.Duration {
	m := r.latest
	if r.smoothed > m {
		m = r.smoothed
	}
	d := m * timeThresholdNum / timeThresholdDen
	if d < granularity {
		d = granularity
	}
	return d
}

// congestionController is a NewReno controller (RFC 9002 Appendix B).
type congestionController struct {
	bbr           *bbrState // non-nil = BBR subset instead of NewReno
	pacingRate    float64   // BBR pacing rate bytes/sec, 0 = cwnd/srtt
	cwnd          int       // bytes
	ssthresh      int       // bytes; 0 = unset (slow start until first loss)
	bytesInFlight int
	// recoveryStart is the send time of the newest packet that was in
	// flight when the current recovery period began; losses of packets
	// sent at or before it do not start a new recovery period.
	recoveryStart time.Time
	inRecovery    bool
}

func newCongestionController() *congestionController {
	return &congestionController{cwnd: initialWindowPkts * maxDatagramSize}
}

func (cc *congestionController) onPacketSent(size int, inFlight bool) {
	if inFlight {
		cc.bytesInFlight += size
	}
}

// onPacketAcked grows the window: cwnd += acked bytes in slow start
// (exponential), cwnd += MSS*acked/cwnd in congestion avoidance
// (approx. +1 MSS per RTT). No growth for packets sent during the
// current recovery period, and none while application-limited in the
// trivial sense bytesInFlight < cwnd/2 after this ack is not checked:
// NewReno as specified in RFC 9002 grows on every ack outside
// recovery; app-limited growth suppression is a known refinement we
// do not implement.
func (cc *congestionController) onPacketAcked(size int, sentAt time.Time) {
	cc.bytesInFlight -= size
	if cc.bytesInFlight < 0 {
		cc.bytesInFlight = 0
	}
	if cc.bbr != nil {
		rtt := time.Since(sentAt)
		if rtt <= 0 {
			rtt = granularity
		}
		cc.cwnd, cc.pacingRate = cc.bbr.onAck(size, rtt, time.Now())
		return
	}
	if cc.inRecovery && !sentAt.After(cc.recoveryStart) {
		return
	}
	if cc.ssthresh == 0 || cc.cwnd < cc.ssthresh {
		cc.cwnd += size // slow start
	} else {
		cc.cwnd += maxDatagramSize * size / cc.cwnd // congestion avoidance
	}
}

// onPacketLost removes the packet from flight and, if it was sent
// after the current recovery period began, enters recovery:
// ssthresh = cwnd/2, cwnd = max(ssthresh, 2*MSS). Returns true if a
// new recovery period started.
func (cc *congestionController) onPacketLost(size int, sentAt, now time.Time) bool {
	cc.bytesInFlight -= size
	if cc.bytesInFlight < 0 {
		cc.bytesInFlight = 0
	}
	if cc.bbr != nil {
		// BBR does not halve cwnd on loss; model handles via bw/RTT.
		return false
	}
	if cc.inRecovery && !sentAt.After(cc.recoveryStart) {
		return false
	}
	cc.inRecovery = true
	cc.recoveryStart = now
	cc.ssthresh = cc.cwnd / 2
	cc.cwnd = cc.ssthresh
	if cc.cwnd < minWindowPkts*maxDatagramSize {
		cc.cwnd = minWindowPkts * maxDatagramSize
	}
	return true
}

// onCongestionEvent is the ECN-CE response: same halving as loss,
// once per recovery period.
func (cc *congestionController) onCongestionEvent(now time.Time) {
	if cc.inRecovery && !now.After(cc.recoveryStart) {
		return
	}
	cc.inRecovery = true
	cc.recoveryStart = now
	cc.ssthresh = cc.cwnd / 2
	cc.cwnd = cc.ssthresh
	if cc.cwnd < minWindowPkts*maxDatagramSize {
		cc.cwnd = minWindowPkts * maxDatagramSize
	}
}

// exitRecoveryIfAckedAfter clears the recovery flag once a packet sent
// after recoveryStart is acknowledged (RFC 9002 Appendix B.5 shape).
func (cc *congestionController) exitRecoveryIfAckedAfter(sentAt time.Time) {
	if cc.inRecovery && sentAt.After(cc.recoveryStart) {
		cc.inRecovery = false
	}
}

// persistentCongestion reports whether lost packets span a duration
// exceeding the persistent congestion threshold (RFC 9002 §7.6:
// (smoothed+max(4*rttvar,granularity)+max_ack_delay) * 3) with no
// acked packet in between; the caller supplies the first/last lost
// send times and whether any acked packet was sent between them.
func persistentCongestion(firstLost, lastLost time.Time, ackedBetween bool, rtt *rttEstimator) bool {
	if ackedBetween || !lastLost.After(firstLost) {
		return false
	}
	return lastLost.Sub(firstLost) > 3*rtt.ptoPeriod()
}

// collapseToMinimum is the persistent-congestion response.
func (cc *congestionController) collapseToMinimum() {
	cc.cwnd = minWindowPkts * maxDatagramSize
	cc.ssthresh = cc.cwnd
}

// canSend reports whether an in-flight packet of size may be sent now.
// A single packet is always allowed when nothing is in flight, so a
// tiny window can never deadlock the connection.
func (cc *congestionController) canSend(size int) bool {
	if cc.bytesInFlight == 0 {
		return true
	}
	return cc.bytesInFlight+size <= cc.cwnd
}

// pacer is a token bucket: tokens refill at rate bytes/sec, capped at
// burst. Rate and burst are refreshed from the congestion controller
// and RTT estimate on every send decision.
type pacer struct {
	tokens float64
	last   time.Time
	burst  float64
}

func newPacer(now time.Time) *pacer {
	burst := float64(initialWindowPkts * maxDatagramSize)
	return &pacer{tokens: burst, last: now, burst: burst}
}

// refresh recomputes rate/burst and refills tokens for elapsed time.
// rate = cwnd / smoothed_rtt, with smoothed_rtt floored at 1ms so a
// loopback/pipe path paces at a high but finite rate.
func (p *pacer) refresh(cc *congestionController, rtt *rttEstimator, now time.Time) {
	srtt := rtt.smoothed
	if srtt < granularity {
		srtt = granularity
	}
	rate := float64(cc.cwnd) / srtt.Seconds() // bytes per second
	if cc.pacingRate > 0 {
		rate = cc.pacingRate
	}
	p.burst = float64(cc.cwnd) / 4
	if p.burst < float64(4*maxDatagramSize) {
		p.burst = float64(4 * maxDatagramSize)
	}
	if p.burst > float64(initialWindowPkts*maxDatagramSize) {
		p.burst = float64(initialWindowPkts * maxDatagramSize)
	}
	if now.After(p.last) {
		p.tokens += rate * now.Sub(p.last).Seconds()
		if p.tokens > p.burst {
			p.tokens = p.burst
		}
		p.last = now
	}
}

// allow consumes tokens for a packet of size if available. The first
// packet after idle (tokens at burst) always passes; a packet larger
// than burst passes when the bucket is full so it cannot starve.
func (p *pacer) allow(size int) bool {
	if p.tokens >= float64(size) || p.tokens >= p.burst {
		p.tokens -= float64(size)
		return true
	}
	return false
}

// detectLostPackets applies RFC 9002 §6.1 to one packet number space:
// packets below largestAcked are lost if they are at least
// packetThreshold behind it, or were sent before now-lossDelay.
// Returns the lost packet numbers (ascending). sent is not mutated.
func detectLostPackets(sent map[uint64]*sentPacket, largestAcked uint64, now time.Time, rtt *rttEstimator) []uint64 {
	if len(sent) == 0 {
		return nil
	}
	lossTime := now.Add(-rtt.lossDelay())
	var lost []uint64
	for pn, sp := range sent {
		if pn >= largestAcked {
			continue
		}
		if largestAcked-pn >= packetThreshold || !sp.sentAt.After(lossTime) {
			lost = append(lost, pn)
		}
	}
	// Ascending order for deterministic retransmission.
	for i := 1; i < len(lost); i++ {
		for j := i; j > 0 && lost[j] < lost[j-1]; j-- {
			lost[j], lost[j-1] = lost[j-1], lost[j]
		}
	}
	return lost
}

// filterRetransmitFrames strips frames that must not be retransmitted
// verbatim (ACK, PADDING, DATAGRAM, CONNECTION_CLOSE, PATH_CHALLENGE /
// PATH_RESPONSE which are path-specific) from an encoded frame block,
// returning the bytes to requeue, or nil if nothing remains.
func filterRetransmitFrames(payload []byte) []byte {
	frames, err := decodeFrames(payload)
	if err != nil {
		return nil
	}
	var out []byte
	for _, f := range frames {
		switch f.typ {
		case framePadding, frameAck, frameAckECN, frameDatagram, frameDatagramLen,
			frameConnCloseTransp, frameConnCloseApp, framePathChallenge, framePathResponse:
			continue
		}
		out = encodeFrame(out, f)
	}
	return out
}
