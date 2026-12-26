package nats

// Route / clustering gossip subset.
//
// Wire subset (modelled on the NATS route protocol):
//   - both sides send INFO {"server_id":...,"route_addr":...} then
//     CONNECT {}
//   - RS+ <subject> [queue] / RS- <subject> [queue] propagate local
//     subscriptions (reference-counted per subject+queue)
//   - RMSG <subject> [reply] <size> forwards a message to a peer
//     whose propagated subscriptions match
//   - gossip: a peer INFO carrying route_addr we are not connected
//     to is dialed, so a seed route discovers the rest of a tree
//
// Loop detection (v0.4.0): every server has a random route ID
// advertised in route INFO. A route whose INFO carries our own
// route ID (self-loop) or a route ID already connected (duplicate
// route) is rejected/closed; when both sides dial each other the
// connection dialed by the smaller route ID is kept. RMSG carries
// a message ID and the visited route-ID path: a message whose path
// already contains our ID, or whose ID was already seen (bounded
// 8192-entry cache), is dropped, so mesh topologies deliver once.
// Subscriptions propagate transitively, so chains (A-B-C) route.
//
// Honest limits: no split-brain handling, account mapping, leaf
// nodes, or JetStream replication, and queue-group selection
// across routes is approximate (each server picks one local
// member; a forwarded copy may also be delivered by the peer).
// Route connections are plain TCP (no TLS/auth in this subset).
// RMSG wire form is extended: RMSG subject reply|- size msgID
// pathCSV (the legacy 3/4-field forms are still accepted).

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
)

type routePeer struct {
	nc       net.Conn
	srv      *server
	wmu      sync.Mutex
	addr     string // dialed/advertised address, for gossip dedup
	remote   string // peer server_id
	remoteID string // peer route ID (loop detection)
	outbound bool   // we dialed this connection
	mu       sync.Mutex
	subs     map[string]int // subject+"\x00"+queue -> refcount (peer's subs)
}

func newRouteID() string {
	var b [8]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// markSeenRouteMsg records a routed message ID; false means it was
// already seen (duplicate/looped copy, drop it).
func (s *server) markSeenRouteMsg(id string) bool {
	if id == "" {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seenRouteMsgs == nil {
		s.seenRouteMsgs = map[string]bool{}
	}
	if s.seenRouteMsgs[id] {
		return false
	}
	s.seenRouteMsgs[id] = true
	s.seenRouteOrd = append(s.seenRouteOrd, id)
	if len(s.seenRouteOrd) > 8192 {
		delete(s.seenRouteMsgs, s.seenRouteOrd[0])
		s.seenRouteOrd = s.seenRouteOrd[1:]
	}
	return true
}

func (s *server) serverName() string {
	if s.opts.ServerName != "" {
		return s.opts.ServerName
	}
	return "sutra"
}

func (s *server) startRoutes() error {
	if s.opts.RouteListen != "" {
		ln, err := net.Listen("tcp", s.opts.RouteListen)
		if err != nil {
			return fmt.Errorf("nats: route listen: %w", err)
		}
		s.routeLn = ln
		go func() {
			for {
				nc, err := ln.Accept()
				if err != nil {
					return
				}
				p := &routePeer{nc: nc, srv: s, subs: map[string]int{}}
				s.addRoute(p)
				go p.serve()
			}
		}()
	}
	for _, addr := range s.opts.Routes {
		go s.dialRoute(addr)
	}
	return nil
}

func (s *server) addRoute(p *routePeer) {
	s.mu.Lock()
	if s.routes == nil {
		s.routes = map[*routePeer]bool{}
	}
	s.routes[p] = true
	// Snapshot local + transitively learned subscriptions.
	counts := map[string]int{}
	for c := range s.clients {
		for _, sb := range c.subs {
			counts[sb.subject+"\x00"+sb.queue]++
		}
	}
	for other := range s.routes {
		if other == p {
			continue
		}
		other.mu.Lock()
		for key := range other.subs {
			counts[key]++
		}
		other.mu.Unlock()
	}
	s.mu.Unlock()
	for key := range counts {
		subject, queue, _ := strings.Cut(key, "\x00")
		p.sendSub(subject, queue, true)
	}
}

func (s *server) removeRoute(p *routePeer) {
	s.mu.Lock()
	delete(s.routes, p)
	s.mu.Unlock()
	p.nc.Close()
}

func (s *server) dialRoute(addr string) {
	if addr == "" || addr == s.opts.RouteListen {
		return
	}
	s.mu.Lock()
	for p := range s.routes {
		if p.addr == addr {
			s.mu.Unlock()
			return
		}
	}
	s.mu.Unlock()
	nc, err := net.Dial("tcp", addr)
	if err != nil {
		return // gossip subset: no retry loop
	}
	p := &routePeer{nc: nc, srv: s, addr: addr, outbound: true, subs: map[string]int{}}
	s.addRoute(p)
	p.serve()
}

func (p *routePeer) write(s string) {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	io.WriteString(p.nc, s)
}

func (p *routePeer) sendSub(subject, queue string, add bool) {
	op := "RS+"
	if !add {
		op = "RS-"
	}
	if queue != "" {
		p.write(fmt.Sprintf("%s %s %s\r\n", op, subject, queue))
	} else {
		p.write(fmt.Sprintf("%s %s\r\n", op, subject))
	}
}

// subCountsLocked counts local and remote (per-peer) interest in
// subject+queue. Caller holds s.mu; peer sub maps are read under
// their own locks (lock order s.mu -> peer.mu everywhere).
func (s *server) subCountsLocked(subject, queue string) (local int, remote map[*routePeer]int) {
	for c := range s.clients {
		for _, sb := range c.subs {
			if sb.subject == subject && sb.queue == queue {
				local++
			}
		}
	}
	remote = map[*routePeer]int{}
	key := subject + "\x00" + queue
	for p := range s.routes {
		p.mu.Lock()
		if n := p.subs[key]; n > 0 {
			remote[p] = n
		}
		p.mu.Unlock()
	}
	return local, remote
}

func (s *server) announceSub(subject, queue string, add bool, exclude *routePeer) {
	s.mu.Lock()
	peers := make([]*routePeer, 0, len(s.routes))
	for p := range s.routes {
		if p != exclude {
			peers = append(peers, p)
		}
	}
	s.mu.Unlock()
	for _, p := range peers {
		p.sendSub(subject, queue, add)
	}
}

// propagateSub announces a local subscription change to all peers,
// but only when total (local+remote) interest crosses 0<->1.
func (s *server) propagateSub(subject, queue string, add bool) {
	s.mu.Lock()
	local, remote := s.subCountsLocked(subject, queue)
	s.mu.Unlock()
	// After an add, local includes the new sub; after a remove it
	// excludes it.
	if add && !(local == 1 && len(remote) == 0) {
		return
	}
	if !add && !(local == 0 && len(remote) == 0) {
		return
	}
	s.announceSub(subject, queue, add, nil)
}

// propagateRemoteSub re-announces a peer's subscription transition
// to the other peers when total interest crosses 0<->1 (transitive
// propagation for chains). Called after the peer's count changed.
func (s *server) propagateRemoteSub(from *routePeer, subject, queue string, add bool) {
	s.mu.Lock()
	local, remote := s.subCountsLocked(subject, queue)
	s.mu.Unlock()
	others := 0
	for p := range remote {
		if p != from {
			others++
		}
	}
	if add && !(local == 0 && others == 0) {
		return
	}
	if !add && !(local == 0 && others == 0) {
		return
	}
	s.announceSub(subject, queue, add, from)
}

// forwardToRoutes sends RMSG to peers (except the ingress peer)
// with a matching propagated subscription, carrying the message ID
// and visited route-ID path for loop detection. Headers are not
// forwarded (plain RMSG subset).
func (s *server) forwardToRoutes(subject, reply string, headers Headers, payload []byte, exclude *routePeer, msgID string, path []string) {
	if strings.HasPrefix(subject, "$JS.") {
		return
	}
	if msgID == "" {
		s.mu.Lock()
		s.routeSeq++
		msgID = fmt.Sprintf("%s-%d", s.routeID, s.routeSeq)
		s.mu.Unlock()
		s.markSeenRouteMsg(msgID)
		path = []string{s.routeID}
	}
	s.mu.Lock()
	peers := make([]*routePeer, 0, len(s.routes))
	for p := range s.routes {
		if p != exclude {
			peers = append(peers, p)
		}
	}
	s.mu.Unlock()
	replyField := reply
	if replyField == "" {
		replyField = "-"
	}
	for _, p := range peers {
		p.mu.Lock()
		match := false
		for key := range p.subs {
			pat, _, _ := strings.Cut(key, "\x00")
			if SubjectMatch(pat, subject) {
				match = true
				break
			}
		}
		p.mu.Unlock()
		if !match {
			continue
		}
		p.write(fmt.Sprintf("RMSG %s %s %d %s %s\r\n%s\r\n",
			subject, replyField, len(payload), msgID, strings.Join(path, ","), payload))
	}
}

func (p *routePeer) serve() {
	defer p.srv.removeRoute(p)
	routeAddr := p.srv.opts.RouteListen
	p.write(fmt.Sprintf("INFO {\"server_id\":%q,\"route_addr\":%q,\"route_id\":%q}\r\nCONNECT {}\r\n",
		p.srv.serverName(), routeAddr, p.srv.routeID))
	r := bufio.NewReader(p.nc)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch strings.ToUpper(fields[0]) {
		case "INFO":
			var info struct {
				ServerID  string `json:"server_id"`
				RouteAddr string `json:"route_addr"`
				RouteID   string `json:"route_id"`
			}
			json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, fields[0]))), &info)
			// Loop detection: a route advertising our own route
			// ID is a self-loop; reject it.
			if info.RouteID != "" && info.RouteID == p.srv.routeID {
				return
			}
			// Dedup: another route to the same route ID (both
			// sides dialed) is a duplicate loop. Keep the
			// connection dialed by the smaller route ID so both
			// sides agree on which one survives.
			p.srv.mu.Lock()
			p.remote = info.ServerID
			p.remoteID = info.RouteID
			var dupPeer *routePeer
			for other := range p.srv.routes {
				if other == p {
					continue
				}
				same := (info.RouteID != "" && other.remoteID == info.RouteID) ||
					(info.RouteID == "" && other.remote != "" && other.remote == info.ServerID)
				if same {
					dupPeer = other
				}
			}
			p.srv.mu.Unlock()
			if dupPeer != nil {
				preferred := (p.srv.routeID < info.RouteID) == p.outbound
				if info.RouteID == "" || !preferred {
					return
				}
				dupPeer.nc.Close()
			}
			// Gossip: dial advertised peers we do not know.
			if info.RouteAddr != "" && info.RouteAddr != p.addr &&
				info.ServerID != p.srv.serverName() && info.RouteID != p.srv.routeID {
				go p.srv.dialRoute(info.RouteAddr)
			}
		case "CONNECT", "PONG":
		case "PING":
			p.write("PONG\r\n")
		case "RS+", "RS-":
			if len(fields) < 2 {
				continue
			}
			queue := ""
			if len(fields) >= 3 {
				queue = fields[2]
			}
			key := fields[1] + "\x00" + queue
			p.mu.Lock()
			before := p.subs[key]
			if fields[0] == "RS+" {
				p.subs[key]++
			} else {
				p.subs[key]--
				if p.subs[key] <= 0 {
					delete(p.subs, key)
				}
			}
			after := p.subs[key]
			p.mu.Unlock()
			if before == 0 && after == 1 {
				p.srv.propagateRemoteSub(p, fields[1], queue, true)
			} else if before == 1 && after == 0 {
				p.srv.propagateRemoteSub(p, fields[1], queue, false)
			}
		case "RMSG":
			// RMSG subject [reply] size            (legacy)
			// RMSG subject reply|- size msgID pathCSV (v0.4.0)
			if len(fields) < 3 || len(fields) > 6 {
				return
			}
			sizeIdx := len(fields) - 1
			msgID := ""
			var path []string
			if len(fields) == 6 {
				sizeIdx = 3
				msgID = fields[4]
				path = strings.Split(fields[5], ",")
			}
			size, err := strconv.Atoi(fields[sizeIdx])
			if err != nil || size < 0 || size > p.srv.opts.maxPayload() {
				return
			}
			reply := ""
			if len(fields) >= 4 && fields[2] != "-" {
				reply = fields[2]
			}
			payload := make([]byte, size+2)
			if _, err := io.ReadFull(r, payload); err != nil {
				return
			}
			// Loop detection: drop messages that already visited
			// us, and duplicate copies arriving via another route.
			looped := false
			for _, id := range path {
				if id == p.srv.routeID {
					looped = true
				}
			}
			if looped || !p.srv.markSeenRouteMsg(msgID) {
				continue
			}
			// Local delivery + forward along the mesh (excluding
			// the ingress peer), extending the visited path.
			p.srv.publishInternalRoute(fields[1], reply, nil, payload[:size],
				true, p, msgID, append(path, p.srv.routeID))
			if p.srv.js != nil {
				p.srv.js.capture(fields[1], "", nil, payload[:size])
			}
		default:
			return
		}
	}
}
