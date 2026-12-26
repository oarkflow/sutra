package wireguard

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// Endpoint DNS re-resolution.
//
// A peer configured with a hostname Endpoint keeps the hostname.
// The address is re-resolved:
//   - before a handshake retry, when the previous initiation went
//     unanswered (handshake failure — the peer may have moved), and
//   - periodically (DeviceConfig.EndpointResolveInterval) while the
//     peer has no live session.
//
// A healthy session's endpoint is never overwritten by DNS: endpoint
// roaming from authenticated packets is more current than DNS. The
// resolver is called without the device lock held; if the endpoint
// changes (roaming or AddPeer) while a resolution is in flight, the
// stale result is discarded.

type resolveJob struct {
	peer *Peer
	host string
	gen  uint64
}

// endpointHostIsIP reports whether the host part of a "host:port"
// endpoint is an IP literal (nothing for DNS to re-resolve).
func endpointHostIsIP(endpoint string) bool {
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil {
		host = endpoint
	}
	_, err = netip.ParseAddr(host)
	return err == nil
}

// claimResolveLocked marks p as resolving and returns the job, if p
// has a re-resolvable hostname endpoint and no resolution is already
// in flight for it.
func (d *Device) claimResolveLocked(p *Peer, now time.Time) (resolveJob, bool) {
	if p.removed || p.endpointHost == "" || p.resolveInFlight {
		return resolveJob{}, false
	}
	if !d.customResolver && endpointHostIsIP(p.endpointHost) {
		return resolveJob{}, false
	}
	p.resolveInFlight = true
	p.lastResolveTry = now
	return resolveJob{peer: p, host: p.endpointHost, gen: p.endpointGen}, true
}

// resolveDueLocked reports whether p's endpoint should be
// re-resolved at now (handshake failure or periodic interval).
func (d *Device) resolveDueLocked(p *Peer, now time.Time) bool {
	if p.endpointHost == "" || p.resolveInFlight {
		return false
	}
	// Throttle: at most one attempt per RekeyTimeout (or per
	// resolve interval, if that is shorter), however often Tick
	// runs or retries fire. Failures are throttled too, so a dead
	// DNS server is not hammered.
	minGap := d.cfg.RekeyTimeout
	if iv := d.cfg.EndpointResolveInterval; iv > 0 && iv < minGap {
		minGap = iv
	}
	if !p.lastResolveTry.IsZero() && now.Sub(p.lastResolveTry) < minGap {
		return false
	}
	// Handshake failure: an initiation is outstanding and its retry
	// (or attempt expiry) is due. Re-resolve first so the retry goes
	// to the peer's current address.
	if p.pendingConn != nil && !p.nextRetry.IsZero() && !now.Before(p.nextRetry) {
		return true
	}
	// Periodic: only while there is no live session to protect.
	// Once a session is established, roaming owns the endpoint
	// until the session dies (RejectAfterTime without a handshake),
	// after which DNS gets its say again.
	iv := d.cfg.EndpointResolveInterval
	if iv <= 0 || now.Sub(p.lastResolveTry) < iv {
		return false
	}
	if p.conn != nil && p.conn.Established() &&
		now.Sub(p.stats.LastHandshake) < d.cfg.RejectAfterTime {
		return false
	}
	return true
}

// runResolveJobs executes claimed jobs without the device lock held
// and applies the results. It returns the first resolution error.
func (d *Device) runResolveJobs(jobs []resolveJob) error {
	var firstErr error
	for _, job := range jobs {
		addr, err := d.cfg.Resolver(job.host)
		if err == nil && addr == nil {
			err = errors.New("resolver returned no address")
		}
		d.mu.Lock()
		p := job.peer
		p.resolveInFlight = false
		// Discard the result if the peer was removed or its
		// endpoint moved (roaming / reconfiguration) while the
		// resolver was running: that endpoint is newer than DNS.
		stale := p.removed || p.endpointGen != job.gen || p.endpointHost != job.host
		if !stale {
			if err != nil {
				p.stats.EndpointResolveFailures++
			} else {
				p.endpoint = addr
				p.endpointGen++
				p.stats.EndpointResolutions++
			}
		}
		d.mu.Unlock()
		if err != nil && firstErr == nil {
			firstErr = fmt.Errorf("wireguard: re-resolve endpoint %q: %w", job.host, err)
		}
	}
	return firstErr
}

// reresolveDue re-resolves every peer endpoint that is due at now.
// Called by Tick before timers run, so a handshake retry in the same
// tick already uses the fresh address. Resolution errors keep the
// old endpoint and are counted in PeerStats, not returned: Tick's
// job is timers, and a DNS outage must not stop them.
func (d *Device) reresolveDue(now time.Time) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	var jobs []resolveJob
	for _, p := range d.peerList {
		if d.resolveDueLocked(p, now) {
			if job, ok := d.claimResolveLocked(p, now); ok {
				jobs = append(jobs, job)
			}
		}
	}
	d.mu.Unlock()
	_ = d.runResolveJobs(jobs)
}

// ReResolveEndpoint forces an immediate re-resolution of one peer's
// configured endpoint hostname, bypassing the interval and throttle.
// It returns an error if the peer is unknown, has no hostname
// endpoint (EndpointAddr was used, or the endpoint was only learned
// by roaming), a resolution is already in flight, or resolution
// fails (the old endpoint is kept in that case).
func (d *Device) ReResolveEndpoint(pub [32]byte) error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return ErrDeviceClosed
	}
	p := d.peers[pub]
	if p == nil {
		d.mu.Unlock()
		return ErrNoPeer
	}
	if p.endpointHost == "" {
		d.mu.Unlock()
		return fmt.Errorf("%w: peer has no hostname endpoint to re-resolve", ErrNoEndpoint)
	}
	if p.resolveInFlight {
		d.mu.Unlock()
		return errors.New("wireguard: endpoint resolution already in progress for peer")
	}
	// Explicit request: resolve even an IP literal through the
	// default resolver (claimResolveLocked would skip it).
	p.resolveInFlight = true
	p.lastResolveTry = d.now()
	job := resolveJob{peer: p, host: p.endpointHost, gen: p.endpointGen}
	d.mu.Unlock()
	return d.runResolveJobs([]resolveJob{job})
}
