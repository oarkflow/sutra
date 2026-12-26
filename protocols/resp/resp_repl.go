package resp

// Replication subset (PSYNC): a primary propagates successful mutating
// commands (the AOF command set, with SELECT markers) to attached
// replicas and keeps a capped backlog for partial resync. Handshake:
// PING, REPLCONF listening-port/capa, PSYNC <replid> <offset> answering
// +CONTINUE (backlog slice) or +FULLRESYNC <replid> <offset> followed
// by a Sutra snapshot bulk (resp_persist.go format, not Redis RDB) and
// then the command stream. Replicas apply the stream, track their
// offset, and answer REPLCONF ACK (on PING/GETACK and after commands);
// the primary PINGs replicas every second. REPLICAOF host port /
// REPLICAOF NO ONE, WAIT, ROLE, and INFO replication are supported.
// Replicas are read-only for client writes (READONLY).
//
// Limits: no diskless-sync delay, chained replicas (PSYNC to a
// replica) get a snapshot but no incremental stream, MULTI is
// propagated as individual commands (not
// atomic), lazy-expiry deletions are not propagated (expiry commands
// are), and PSYNC requires the replica to authenticate like a client
// (Options.MasterAuth) when the primary has a password.

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

type replicaConn struct {
	cn            *conn
	ackOffset     int64
	lastAck       time.Time
	listeningPort string
	syncing       bool
	pending       []byte
}

func newReplID() string {
	var b [20]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%040x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// propagate appends one mutating command to the backlog and replicas.
// Caller holds execMu.
func (s *server) propagate(cn *conn, cmd string, args []string) {
	if cmd == "XREADGROUP" {
		var out []string
		for i := 0; i < len(args); i++ {
			if strings.EqualFold(args[i], "BLOCK") {
				i++
				continue
			}
			out = append(out, args[i])
		}
		args = out
	}
	var buf bytes.Buffer
	if cn.db != s.replDB {
		writeRESPCommand(&buf, []string{"SELECT", strconv.Itoa(cn.db)})
		s.replDB = cn.db
	}
	writeRESPCommand(&buf, args)
	s.propagateRaw(buf.Bytes())
}

func (s *server) propagateRaw(data []byte) {
	s.replBacklog = append(s.replBacklog, data...)
	s.replOffset += int64(len(data))
	capSize := s.opts.ReplBacklogSize
	if capSize <= 0 {
		capSize = 1 << 20
	}
	if len(s.replBacklog) > capSize {
		drop := len(s.replBacklog) - capSize
		s.replBacklog = append([]byte(nil), s.replBacklog[drop:]...)
		s.replBacklogFrom += int64(drop)
	}
	for rc := range s.replicas {
		if rc.syncing {
			rc.pending = append(rc.pending, data...)
		} else {
			rc.cn.writeBytes(data) // errors surface in serveReplica
		}
	}
}

func (s *server) cmdReplication(cn *conn, w io.Writer, cmd string, args []string) {
	switch cmd {
	case "REPLICAOF", "SLAVEOF":
		if strings.EqualFold(args[1], "NO") && strings.EqualFold(args[2], "ONE") {
			s.stopReplicationLocked()
			if reg := s.opts.ClusterRegistry; reg != nil {
				reg.mu.Lock()
				if self := reg.nodes[s.clusterID]; self != nil {
					self.role, self.masterID = "master", ""
				}
				reg.gossipLocked()
				reg.mu.Unlock()
			}
			simple(w, "OK")
			return
		}
		if _, err := strconv.Atoi(args[2]); err != nil {
			errReply(w, "Invalid port number")
			return
		}
		s.startReplicationLocked(net.JoinHostPort(args[1], args[2]))
		simple(w, "OK")
	case "PSYNC":
		s.cmdPSync(cn, w, args)
	case "REPLCONF":
		for i := 1; i+1 < len(args); i += 2 {
			switch strings.ToUpper(args[i]) {
			case "ACK":
				if n, err := strconv.ParseInt(args[i+1], 10, 64); err == nil {
					for rc := range s.replicas {
						if rc.cn == cn {
							rc.ackOffset = n
							rc.lastAck = time.Now()
						}
					}
				}
			case "LISTENING-PORT":
				for rc := range s.replicas {
					if rc.cn == cn {
						rc.listeningPort = args[i+1]
					}
				}
			case "GETACK":
				arrayHdr(w, 3)
				bulk(w, "REPLCONF")
				bulk(w, "ACK")
				bulk(w, strconv.FormatInt(s.slaveOffset, 10))
				return
			}
		}
		simple(w, "OK")
	case "WAIT":
		n, err1 := strconv.Atoi(args[1])
		timeoutMs, err2 := strconv.ParseInt(args[2], 10, 64)
		if err1 != nil || err2 != nil || n < 0 || timeoutMs < 0 {
			intErr(w)
			return
		}
		target := s.replOffset
		deadline := time.Time{}
		if timeoutMs > 0 {
			deadline = time.Now().Add(time.Duration(timeoutMs) * time.Millisecond)
		}
		for {
			acked := 0
			for rc := range s.replicas {
				if rc.ackOffset >= target {
					acked++
				}
			}
			if acked >= n || cn.inExec || cn.inScript > 0 ||
				(!deadline.IsZero() && !time.Now().Before(deadline)) {
				intReply(w, int64(acked))
				return
			}
			s.execMu.Unlock()
			time.Sleep(5 * time.Millisecond)
			s.execMu.Lock()
		}
	case "ROLE":
		if s.isReplica {
			host, port := splitAddr(s.replicaOfAddr)
			state := "connecting"
			if s.masterLinkUp {
				state = "connected"
			}
			arrayHdr(w, 5)
			bulk(w, "slave")
			bulk(w, host)
			intReply(w, int64(port))
			bulk(w, state)
			intReply(w, s.slaveOffset)
			return
		}
		arrayHdr(w, 3)
		bulk(w, "master")
		intReply(w, s.replOffset)
		arrayHdr(w, len(s.replicas))
		for rc := range s.replicas {
			host, _ := splitAddr(rc.cn.c.RemoteAddr().String())
			port := rc.listeningPort
			if port == "" {
				_, p := splitAddr(rc.cn.c.RemoteAddr().String())
				port = strconv.Itoa(p)
			}
			arrayHdr(w, 3)
			bulk(w, host)
			bulk(w, port)
			bulk(w, strconv.FormatInt(rc.ackOffset, 10))
		}
	}
}

// cmdPSync registers the connection as a replica and hijacks it after
// the +FULLRESYNC/+CONTINUE reply. Caller holds execMu.
func (s *server) cmdPSync(cn *conn, w io.Writer, args []string) {
	reqID := args[1]
	reqOffset, err := strconv.ParseInt(args[2], 10, 64)
	if err != nil {
		errReply(w, "Invalid offset")
		return
	}
	partial := reqID == s.replID && reqOffset >= s.replBacklogFrom &&
		reqOffset <= s.replOffset && reqOffset >= 0
	rc := &replicaConn{cn: cn, syncing: true, lastAck: time.Now()}
	var payload []byte
	if partial {
		rc.ackOffset = reqOffset
		payload = append([]byte(nil),
			s.replBacklog[reqOffset-s.replBacklogFrom:]...)
		fmt.Fprintf(w, "+CONTINUE %s\r\n", s.replID)
	} else {
		rc.ackOffset = s.replOffset
		payload = s.serializeSnapshot()
		fmt.Fprintf(w, "+FULLRESYNC %s %d\r\n", s.replID, s.replOffset)
	}
	s.replicas[rc] = true
	if len(s.replicas) == 1 {
		s.replPingStop = make(chan struct{})
		go s.replPingLoop(s.replPingStop)
	}
	cn.afterReply = func() {
		if partial {
			if len(payload) > 0 {
				cn.writeBytes(payload)
			}
		} else {
			var hdr bytes.Buffer
			fmt.Fprintf(&hdr, "$%d\r\n", len(payload))
			cn.writeBytes(hdr.Bytes())
			cn.writeBytes(payload)
		}
		// Flush commands propagated while the snapshot was in flight.
		s.execMu.Lock()
		rc.syncing = false
		pending := rc.pending
		rc.pending = nil
		if len(pending) > 0 {
			cn.writeBytes(pending)
		}
		s.execMu.Unlock()
		s.serveReplica(rc)
	}
}

// serveReplica reads REPLCONF ACK/PING from a replica until disconnect.
func (s *server) serveReplica(rc *replicaConn) {
	defer func() {
		s.execMu.Lock()
		delete(s.replicas, rc)
		if len(s.replicas) == 0 && s.replPingStop != nil {
			close(s.replPingStop)
			s.replPingStop = nil
		}
		s.execMu.Unlock()
		rc.cn.c.Close()
	}()
	for {
		args, err := readCommand(rc.cn.r, s.opts.MaxBulk)
		if err != nil {
			return
		}
		if len(args) == 0 {
			continue
		}
		switch strings.ToUpper(args[0]) {
		case "REPLCONF":
			for i := 1; i+1 < len(args); i += 2 {
				if strings.EqualFold(args[i], "ACK") {
					if n, err := strconv.ParseInt(args[i+1], 10, 64); err == nil {
						s.execMu.Lock()
						rc.ackOffset = n
						rc.lastAck = time.Now()
						s.execMu.Unlock()
					}
				}
			}
		case "PING":
			rc.cn.writeBytes([]byte("+PONG\r\n"))
		}
	}
}

func (s *server) replPingLoop(stop chan struct{}) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			s.execMu.Lock()
			if len(s.replicas) > 0 && !s.isReplica {
				s.propagateRaw([]byte("*1\r\n$4\r\nPING\r\n"))
			}
			s.execMu.Unlock()
		}
	}
}

// startReplicationLocked begins (or restarts) replication from addr.
// Caller holds execMu.
func (s *server) startReplicationLocked(addr string) {
	s.stopReplicationLocked()
	s.isReplica = true
	s.replicaOfAddr = addr
	s.masterLinkUp = false
	s.replGen++
	gen := s.replGen
	stop := make(chan struct{})
	s.replStop = stop
	go s.replicaLoop(addr, gen, stop)
}

// stopReplicationLocked promotes this server to primary. Caller holds
// execMu.
func (s *server) stopReplicationLocked() {
	if s.replStop != nil {
		close(s.replStop)
		s.replStop = nil
	}
	s.replGen++
	s.isReplica = false
	s.replicaOfAddr = ""
	s.masterLinkUp = false
	if s.slaveOffset > s.replOffset {
		s.replOffset = s.slaveOffset
		s.replBacklog = nil
		s.replBacklogFrom = s.replOffset
	}
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (s *server) replicaLoop(addr string, gen int, stop chan struct{}) {
	for {
		select {
		case <-stop:
			return
		default:
		}
		err := s.replicaSession(addr, gen, stop)
		_ = err
		s.execMu.Lock()
		if gen == s.replGen {
			s.masterLinkUp = false
		}
		s.execMu.Unlock()
		select {
		case <-stop:
			return
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func (s *server) replicaSession(addr string, gen int, stop chan struct{}) error {
	d := net.Dialer{Timeout: 5 * time.Second}
	c, err := d.Dial("tcp", addr)
	if err != nil {
		return err
	}
	defer c.Close()
	// Close the socket when replication is stopped.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-stop:
			c.Close()
		case <-done:
		}
	}()
	r := bufio.NewReader(c)
	send := func(args ...string) error {
		var buf bytes.Buffer
		writeRESPCommand(&buf, args)
		_, err := c.Write(buf.Bytes())
		return err
	}
	if s.opts.MasterAuth != "" {
		if err := send("AUTH", s.opts.MasterAuth); err != nil {
			return err
		}
		if _, err := readReply(r); err != nil {
			return err
		}
	}
	if err := send("PING"); err != nil {
		return err
	}
	if v, err := readReply(r); err != nil || v != "PONG" {
		return fmt.Errorf("primary PING failed: %v %v", v, err)
	}
	_, myPort := splitAddr(s.clusterAddr)
	if err := send("REPLCONF", "listening-port", strconv.Itoa(myPort)); err != nil {
		return err
	}
	if _, err := readReply(r); err != nil {
		return err
	}
	if err := send("REPLCONF", "capa", "psync2"); err != nil {
		return err
	}
	if _, err := readReply(r); err != nil {
		return err
	}
	s.execMu.Lock()
	reqID, reqOffset := "?", int64(-1)
	if s.masterReplID != "" && s.slaveOffset > 0 {
		reqID, reqOffset = s.masterReplID, s.slaveOffset
	}
	s.execMu.Unlock()
	if err := send("PSYNC", reqID, strconv.FormatInt(reqOffset, 10)); err != nil {
		return err
	}
	line, err := readLine(r, 64<<10)
	if err != nil {
		return err
	}
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return fmt.Errorf("empty PSYNC reply")
	}
	switch fields[0] {
	case "+FULLRESYNC":
		if len(fields) != 3 {
			return fmt.Errorf("bad FULLRESYNC reply %q", line)
		}
		offset, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil {
			return err
		}
		hdr, err := readLine(r, 64<<10)
		if err != nil {
			return err
		}
		if !strings.HasPrefix(hdr, "$") {
			return fmt.Errorf("bad snapshot header %q", hdr)
		}
		n, err := strconv.Atoi(hdr[1:])
		if err != nil || n < 0 {
			return fmt.Errorf("bad snapshot length %q", hdr)
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(r, payload); err != nil {
			return err
		}
		s.execMu.Lock()
		err = s.loadSnapshot(payload)
		if err == nil {
			s.masterReplID = fields[1]
			s.slaveOffset = offset
			s.masterLinkUp = true
			s.masterLastIO = time.Now()
		}
		s.execMu.Unlock()
		if err != nil {
			return err
		}
	case "+CONTINUE":
		s.execMu.Lock()
		if len(fields) > 1 {
			s.masterReplID = fields[1]
		}
		s.masterLinkUp = true
		s.masterLastIO = time.Now()
		s.execMu.Unlock()
	default:
		return fmt.Errorf("PSYNC rejected: %s", line)
	}
	if err := send("REPLCONF", "ACK", strconv.FormatInt(s.currentSlaveOffset(), 10)); err != nil {
		return err
	}
	// Apply the command stream.
	cr := &countingReader{r: r}
	br := bufio.NewReader(cr)
	apply := &conn{s: s, c: c, authed: true, user: "default", fromMaster: true,
		subs: map[string]bool{}, psubs: map[string]bool{},
		watch: map[watchKey]uint64{}, watchFlush: map[int]uint64{}}
	for {
		before := cr.n
		// bufio may have buffered bytes beyond the last command;
		// countingReader counts at fill time, so account by
		// (bytes read from socket) - (bytes still buffered).
		bufferedBefore := int64(br.Buffered())
		args, err := readCommand(br, s.opts.MaxBulk)
		if err != nil {
			return err
		}
		consumed := (cr.n - before) - (int64(br.Buffered()) - bufferedBefore)
		if len(args) == 0 {
			continue
		}
		cmd := strings.ToUpper(args[0])
		s.execMu.Lock()
		s.slaveOffset += consumed
		s.masterLastIO = time.Now()
		offset := s.slaveOffset
		var discard strings.Builder
		switch cmd {
		case "PING", "REPLCONF":
			// offset-only; ACK below
		default:
			s.dispatch(apply, &discard, args)
		}
		s.execMu.Unlock()
		if err := send("REPLCONF", "ACK", strconv.FormatInt(offset, 10)); err != nil {
			return err
		}
	}
}

func (s *server) currentSlaveOffset() int64 {
	s.execMu.Lock()
	defer s.execMu.Unlock()
	return s.slaveOffset
}

// ---- INFO ----

func (s *server) infoText(args []string) string {
	section := ""
	if len(args) > 1 {
		section = strings.ToLower(args[1])
	}
	want := func(name string) bool { return section == "" || section == name }
	var b strings.Builder
	mode, cluster := "standalone", 0
	if s.opts.ClusterRegistry != nil || len(s.opts.ClusterSlots) > 0 {
		mode, cluster = "cluster", 1
	}
	role := "master"
	if s.isReplica {
		role = "slave"
	}
	if want("server") {
		_, port := splitAddr(s.clusterAddr)
		fmt.Fprintf(&b, "# Server\r\nredis_version:7.0.0-sutra\r\nredis_mode:%s\r\ntcp_port:%d\r\nuptime_in_seconds:%d\r\nconfig_file:\r\n",
			mode, port, int64(time.Since(s.startTime).Seconds()))
	}
	if want("persistence") {
		aofEnabled, aofRewrite, rdbProgress := 0, 0, 0
		if s.aof != nil {
			aofEnabled = 1
		}
		if s.aofRewriteInProgress {
			aofRewrite = 1
		}
		if s.rdbInProgress {
			rdbProgress = 1
		}
		fmt.Fprintf(&b, "# Persistence\r\nloading:0\r\nrdb_bgsave_in_progress:%d\r\nrdb_last_save_time:%d\r\nrdb_last_bgsave_status:ok\r\naof_enabled:%d\r\naof_rewrite_in_progress:%d\r\naof_last_bgrewrite_status:ok\r\n",
			rdbProgress, s.lastSave.Unix(), aofEnabled, aofRewrite)
	}
	if want("replication") {
		b.WriteString("# Replication\r\n")
		fmt.Fprintf(&b, "role:%s\r\n", role)
		if s.isReplica {
			host, port := splitAddr(s.replicaOfAddr)
			link := "down"
			if s.masterLinkUp {
				link = "up"
			}
			lastIO := int64(-1)
			if !s.masterLastIO.IsZero() {
				lastIO = int64(time.Since(s.masterLastIO).Seconds())
			}
			fmt.Fprintf(&b, "master_host:%s\r\nmaster_port:%d\r\nmaster_link_status:%s\r\nmaster_last_io_seconds_ago:%d\r\nmaster_sync_in_progress:0\r\nslave_repl_offset:%d\r\nslave_read_only:1\r\nconnected_slaves:%d\r\n",
				host, port, link, lastIO, s.slaveOffset, len(s.replicas))
		} else {
			fmt.Fprintf(&b, "connected_slaves:%d\r\n", len(s.replicas))
			i := 0
			for rc := range s.replicas {
				host, _ := splitAddr(rc.cn.c.RemoteAddr().String())
				port := rc.listeningPort
				if port == "" {
					_, p := splitAddr(rc.cn.c.RemoteAddr().String())
					port = strconv.Itoa(p)
				}
				lag := int64(time.Since(rc.lastAck).Seconds())
				fmt.Fprintf(&b, "slave%d:ip=%s,port=%s,state=online,offset=%d,lag=%d\r\n",
					i, host, port, rc.ackOffset, lag)
				i++
			}
		}
		replID := s.replID
		offset := s.replOffset
		if s.isReplica && s.masterReplID != "" {
			replID = s.masterReplID
			offset = s.slaveOffset
		}
		fmt.Fprintf(&b, "master_replid:%s\r\nmaster_repl_offset:%d\r\nrepl_backlog_active:1\r\nrepl_backlog_size:%d\r\nrepl_backlog_first_byte_offset:%d\r\nrepl_backlog_histlen:%d\r\n",
			replID, offset, len(s.replBacklog), s.replBacklogFrom+1, len(s.replBacklog))
	}
	if want("cluster") {
		fmt.Fprintf(&b, "# Cluster\r\ncluster_enabled:%d\r\n", cluster)
	}
	if want("keyspace") {
		b.WriteString("# Keyspace\r\n")
		for i := range s.dbs {
			if n := len(s.allKeys(i, "*")); n > 0 {
				fmt.Fprintf(&b, "db%d:keys=%d,expires=0,avg_ttl=0\r\n", i, n)
			}
		}
	}
	return b.String()
}
