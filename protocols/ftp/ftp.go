// Package ftp implements an FTP server subset: USER/PASS/SYST/FEAT/TYPE/
// PWD/CWD/CDUP/PASV/EPSV/PORT/EPRT/LIST/NLST/MLST/MLSD/RETR/STOR/DELE/
// MKD/RMD/SIZE/REST/OPTS/QUIT with passive and active data connections,
// REST resume for RETR/STOR, explicit FTPS (AUTH TLS + PBSZ/PROT) and
// implicit FTPS (Options.ImplicitTLS / ServeImplicitTLS: TLS from the
// first byte, data channel protected by default) when Options.TLSConfig
// is set, CCC to clear the control channel after AUTH TLS, and MODE Z
// (zlib-compressed data channel, advertised in FEAT) with OPTS MODE Z
// LEVEL negotiation. MLST/MLSD facts: Type, Size, Modify, Create,
// Perm, Unique, Media-Type, selectable via OPTS MLST. MODE Z composes
// with PROT P (compress, then TLS; PBSZ must still be 0). PROT S/E
// unsupported.
// Any username/password is accepted unless Options.CheckAuth is set.
package ftp

import (
	"bufio"
	"compress/zlib"
	"context"
	"crypto/tls"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

const Definition = `protocol ftp {
  bearer tcp(control) + tcp(data, passive)
  framing lines { code: u16, text }
  session { greeting -> auth -> transfer loop }
  map RETR -> file.read
  map STOR -> file.write
  compliance { unknown_fields: reject }
}`

type Options struct {
	CheckAuth func(user, pass string) bool
	MaxBody   int64
	// TLSConfig enables explicit FTPS: AUTH TLS wraps the control
	// connection; PROT P then wraps data connections too. Nil disables
	// AUTH (502). The config must carry a server certificate.
	TLSConfig *tls.Config
	// ImplicitTLS wraps the control connection in TLS immediately on
	// connect (no plaintext greeting, no AUTH TLS needed) and defaults
	// the data channel to PROT P. Requires TLSConfig.
	ImplicitTLS bool
}

type server struct {
	h    kernel.Handler
	opts Options
	mu   sync.Mutex
	data map[string][]byte
	dirs map[string]bool
	mods map[string]time.Time
	// creates/ids back the MLST Create/Unique facts.
	creates map[string]time.Time
	ids     map[string]uint64
	nextID  uint64
}

func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

// ServeImplicitTLS serves implicit FTPS: the control connection is
// TLS-wrapped from connect and data connections are TLS-wrapped by
// default (PROT C can clear the data channel; CCC clears control).
func ServeImplicitTLS(addr string, h kernel.Handler, cfg *tls.Config) (net.Listener, error) {
	if cfg == nil {
		return nil, fmt.Errorf("ftp: ServeImplicitTLS requires a TLS config")
	}
	return ServeWithOptions(addr, h, Options{TLSConfig: cfg, ImplicitTLS: true})
}

func ServeWithOptions(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	if opts.ImplicitTLS && opts.TLSConfig == nil {
		return nil, fmt.Errorf("ftp: ImplicitTLS requires TLSConfig")
	}
	if opts.MaxBody <= 0 {
		opts.MaxBody = 64 << 20
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &server{h: h, opts: opts, data: map[string][]byte{}, dirs: map[string]bool{"/": true},
		mods: map[string]time.Time{}, creates: map[string]time.Time{"/": time.Now().UTC()},
		ids: map[string]uint64{"/": 1}, nextID: 1}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(c)
		}
	}()
	return ln, nil
}

func (s *server) call(op, target string, body []byte) (*kernel.Reply, error) {
	return s.h.Handle(context.Background(), &kernel.Interaction{
		Protocol: "ftp", Kind: kernel.KindRequestReply, Operation: op,
		Target: target, Args: []string{target}, Body: body,
	})
}

func (s *server) readFile(p string) ([]byte, bool) {
	if s.h != nil {
		rep, err := s.call("file.read", p, nil)
		if err == nil && rep != nil && rep.Status != 404 {
			return rep.Body, true
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.data[p]
	return append([]byte(nil), b...), ok
}

func (s *server) writeFile(p string, b []byte) {
	if s.h != nil {
		s.call("file.write", p, b)
	}
	s.mu.Lock()
	s.data[p] = append([]byte(nil), b...)
	s.mods[p] = time.Now().UTC()
	if _, ok := s.creates[p]; !ok {
		s.creates[p] = s.mods[p]
	}
	if s.ids[p] == 0 {
		s.nextID++
		s.ids[p] = s.nextID
	}
	s.mu.Unlock()
}

func (s *server) listDir(p string) []string {
	seen := map[string]bool{}
	var names []string
	add := func(full string) {
		if full == p {
			return
		}
		if path.Dir(full) == p {
			n := path.Base(full)
			if !seen[n] {
				seen[n] = true
				names = append(names, n)
			}
		}
	}
	s.mu.Lock()
	for k := range s.data {
		add(k)
	}
	for k := range s.dirs {
		add(k)
	}
	s.mu.Unlock()
	if s.h != nil {
		if rep, err := s.call("file.list", p, nil); err == nil && rep != nil {
			for _, n := range rep.Args {
				if !seen[n] {
					seen[n] = true
					names = append(names, n)
				}
			}
		}
	}
	sort.Strings(names)
	return names
}

// mlstFactNames is the supported fact set, in wire order.
var mlstFactNames = []string{"Type", "Size", "Modify", "Create", "Perm", "Unique", "Media-Type"}

// mediaType is a small extension map for the MLST Media-Type fact.
func mediaType(p string) string {
	switch strings.ToLower(path.Ext(p)) {
	case ".txt", ".md", ".log":
		return "text/plain"
	case ".html", ".htm":
		return "text/html"
	case ".json":
		return "application/json"
	case ".xml":
		return "application/xml"
	case ".csv":
		return "text/csv"
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".gif":
		return "image/gif"
	case ".pdf":
		return "application/pdf"
	case ".zip":
		return "application/zip"
	}
	return "application/octet-stream"
}

// mlstFacts returns RFC 3659 facts for a path, restricted to sel
// (nil = all supported). E.g. "Type=file;Size=5;Modify=...;".
// Size is file-only; Perm is the RFC 3659 letter set this server
// grants (file adfrw, dir cdeflmp); Unique is a stable per-entry ID
// for the server's lifetime (handler-only entries get a path hash).
func (s *server) mlstFacts(p string, sel []string) (string, bool) {
	s.mu.Lock()
	isDir := s.dirs[p]
	data, isFile := s.data[p]
	mod := s.mods[p]
	create := s.creates[p]
	id := s.ids[p]
	s.mu.Unlock()
	if !isDir && !isFile && s.h != nil {
		if b, ok := s.readFile(p); ok {
			data, isFile = b, true
		}
	}
	if !isDir && !isFile {
		return "", false
	}
	now := time.Now().UTC()
	if mod.IsZero() {
		mod = now
	}
	if create.IsZero() {
		create = mod
	}
	unique := fmt.Sprint(id)
	if id == 0 { // handler-only entry: stable path-derived ID
		h := fnv.New64a()
		h.Write([]byte(p))
		unique = fmt.Sprint(h.Sum64())
	}
	all := map[string]string{}
	if isDir {
		all["Type"] = "dir"
		all["Perm"] = "cdeflmp"
	} else {
		all["Type"] = "file"
		all["Size"] = fmt.Sprint(len(data))
		all["Perm"] = "adfrw"
		all["Media-Type"] = mediaType(p)
	}
	all["Modify"] = mod.UTC().Format("20060102150405")
	all["Create"] = create.UTC().Format("20060102150405")
	all["Unique"] = unique
	if sel == nil {
		sel = mlstFactNames
	}
	var b strings.Builder
	for _, name := range sel {
		if v, ok := all[name]; ok {
			fmt.Fprintf(&b, "%s=%s;", name, v)
		}
	}
	return b.String(), true
}

type session struct {
	s          *server
	c          net.Conn
	raw        net.Conn // underlying connection, for CCC unwrap
	r          *bufio.Reader
	w          *bufio.Writer
	user       string
	authed     bool
	cwd        string
	dataLn     net.Listener
	activeAddr string // PORT/EPRT target; server dials it per transfer
	restOffset int64  // REST resume offset, consumed by next RETR/STOR
	tlsActive  bool
	protP      bool     // PROT P: wrap data connections in TLS
	modeZ      bool     // MODE Z: zlib-compress the data channel
	modeZLevel int      // OPTS MODE Z LEVEL n (0-9); -1 = zlib default
	mlstSel    []string // OPTS MLST fact selection; nil = all
}

func (s *server) handle(c net.Conn) {
	defer c.Close()
	sess := &session{s: s, c: c, raw: c, r: bufio.NewReader(c), w: bufio.NewWriter(c), cwd: "/", modeZLevel: -1}
	if s.opts.ImplicitTLS {
		// TLS from the first byte: no plaintext greeting is sent
		// until the handshake completes.
		tc := tls.Server(c, s.opts.TLSConfig)
		tc.SetDeadline(time.Now().Add(30 * time.Second))
		if err := tc.Handshake(); err != nil {
			return
		}
		tc.SetDeadline(time.Time{})
		sess.c = tc
		sess.r = bufio.NewReader(tc)
		sess.w = bufio.NewWriter(tc)
		sess.tlsActive = true
		sess.protP = true
	}
	defer func() {
		if sess.dataLn != nil {
			sess.dataLn.Close()
		}
	}()
	sess.reply(220, "Sutra FTP ready")
	for {
		line, err := readLine(sess.r)
		if err != nil {
			return
		}
		cmd, arg := splitCmd(line)
		if sess.dispatch(cmd, arg) {
			return
		}
	}
}

func (ss *session) reply(code int, msg string) {
	fmt.Fprintf(ss.w, "%d %s\r\n", code, msg)
	ss.w.Flush()
}

func (ss *session) resolve(arg string) string {
	if arg == "" {
		return ss.cwd
	}
	if strings.HasPrefix(arg, "/") {
		return path.Clean(arg)
	}
	return path.Clean(path.Join(ss.cwd, arg))
}

func (ss *session) openData() (net.Conn, error) {
	var dc net.Conn
	var err error
	if ss.activeAddr != "" {
		// Active mode: server dials the client's PORT/EPRT address.
		addr := ss.activeAddr
		ss.activeAddr = ""
		d := net.Dialer{Timeout: 30 * time.Second}
		dc, err = d.Dial("tcp", addr)
		if err != nil {
			return nil, err
		}
	} else if ss.dataLn != nil {
		ln := ss.dataLn
		ss.dataLn = nil
		defer ln.Close()
		if tl, ok := ln.(*net.TCPListener); ok {
			tl.SetDeadline(time.Now().Add(30 * time.Second))
		}
		dc, err = ln.Accept()
		if err != nil {
			return nil, err
		}
	} else {
		return nil, fmt.Errorf("no data connection")
	}
	dc.SetDeadline(time.Now().Add(60 * time.Second))
	if ss.protP && ss.s.opts.TLSConfig != nil {
		tc := tls.Server(dc, ss.s.opts.TLSConfig)
		if err := tc.Handshake(); err != nil {
			dc.Close()
			return nil, err
		}
		return tc, nil
	}
	return dc, nil
}

// wrapDataWriter returns the writer for a data connection: a zlib
// writer in MODE Z, the connection itself otherwise. The returned
// closer must be called before closing dc (it flushes the zlib trailer
// in MODE Z; it never closes dc).
func (ss *session) wrapDataWriter(dc net.Conn) (io.Writer, func()) {
	if ss.modeZ {
		zw, err := zlib.NewWriterLevel(dc, ss.modeZLevel)
		if err != nil { // level validated at OPTS time; fall back
			zw = zlib.NewWriter(dc)
		}
		return zw, func() { zw.Close() }
	}
	return dc, func() {}
}

// wrapDataReader returns the reader for a data connection (zlib in
// MODE Z). A corrupt zlib stream yields an error reader.
func (ss *session) wrapDataReader(dc net.Conn) io.Reader {
	if ss.modeZ {
		zr, err := zlib.NewReader(dc)
		if err != nil {
			return errReader{err}
		}
		return zr
	}
	return dc
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func (ss *session) dispatch(cmd, arg string) bool {
	s := ss.s
	switch cmd {
	case "USER":
		ss.user = arg
		ss.reply(331, "Password required")
	case "PASS":
		if s.opts.CheckAuth != nil && !s.opts.CheckAuth(ss.user, arg) {
			ss.reply(530, "Login incorrect")
			break
		}
		ss.authed = true
		ss.reply(230, "Login successful")
	case "SYST":
		ss.reply(215, "UNIX Type: L8")
	case "FEAT":
		io.WriteString(ss.w, "211-Features:\r\n PASV\r\n EPSV\r\n EPRT\r\n SIZE\r\n REST STREAM\r\n MLST Type*;Size*;Modify*;Create*;Perm*;Unique*;Media-Type*;\r\n UTF8\r\n MODE Z\r\n")
		if s.opts.TLSConfig != nil {
			io.WriteString(ss.w, " AUTH TLS\r\n PBSZ\r\n PROT\r\n CCC\r\n")
		}
		io.WriteString(ss.w, "211 End\r\n")
		ss.w.Flush()
	case "TYPE":
		ss.reply(200, "Type set")
	case "MODE":
		switch strings.ToUpper(arg) {
		case "S":
			ss.modeZ = false
			ss.reply(200, "Mode set to S (stream)")
		case "Z":
			ss.modeZ = true
			ss.reply(200, "Mode set to Z (zlib compressed)")
		default:
			ss.reply(504, "Unknown MODE")
		}
	case "STRU", "NOOP":
		ss.reply(200, "OK")
	case "CCC":
		// Clear command channel (RFC 4217): reply over TLS, then drop
		// back to plaintext on the underlying connection. The data
		// channel protection level (PROT) is unchanged. No TLS
		// close_notify is sent; the peer switches to plaintext after
		// the 200 reply, so the TLS session is simply abandoned.
		if !ss.tlsActive {
			ss.reply(503, "CCC requires an encrypted control channel")
			break
		}
		ss.reply(200, "Control channel cleared")
		ss.c = ss.raw
		ss.r = bufio.NewReader(ss.raw)
		ss.w = bufio.NewWriter(ss.raw)
		ss.tlsActive = false
	case "OPTS":
		ss.handleOpts(arg)
	case "AUTH":
		if !strings.EqualFold(arg, "TLS") && !strings.EqualFold(arg, "SSL") {
			ss.reply(504, "Unknown AUTH type")
			break
		}
		if s.opts.TLSConfig == nil {
			ss.reply(502, "AUTH TLS not available")
			break
		}
		if ss.tlsActive {
			ss.reply(503, "Already using TLS")
			break
		}
		ss.reply(234, "Proceed with negotiation")
		tc := tls.Server(ss.c, s.opts.TLSConfig)
		tc.SetDeadline(time.Now().Add(30 * time.Second))
		if err := tc.Handshake(); err != nil {
			return true
		}
		tc.SetDeadline(time.Time{})
		ss.c = tc
		ss.r = bufio.NewReader(tc)
		ss.w = bufio.NewWriter(tc)
		ss.tlsActive = true
		ss.authed = false // re-authenticate over the encrypted channel
	case "PBSZ":
		if !ss.tlsActive {
			ss.reply(503, "PBSZ requires AUTH TLS first")
		} else if arg != "0" {
			ss.reply(501, "PBSZ must be 0 for TLS")
		} else {
			ss.reply(200, "PBSZ=0")
		}
	case "PROT":
		switch strings.ToUpper(arg) {
		case "P":
			if !ss.tlsActive {
				ss.reply(503, "PROT P requires AUTH TLS first")
			} else {
				ss.protP = true
				ss.reply(200, "Data channel protected")
			}
		case "C":
			ss.protP = false
			ss.reply(200, "Data channel clear")
		default:
			ss.reply(504, "PROT level not supported")
		}
	case "PORT":
		parts := strings.Split(arg, ",")
		if len(parts) != 6 {
			ss.reply(501, "Bad PORT argument")
			break
		}
		nums := make([]int, 6)
		bad := false
		for i, p := range parts {
			n, err := strconv.Atoi(strings.TrimSpace(p))
			if err != nil || n < 0 || n > 255 {
				bad = true
				break
			}
			nums[i] = n
		}
		if bad {
			ss.reply(501, "Bad PORT argument")
			break
		}
		if ss.dataLn != nil {
			ss.dataLn.Close()
			ss.dataLn = nil
		}
		ss.activeAddr = net.JoinHostPort(
			fmt.Sprintf("%d.%d.%d.%d", nums[0], nums[1], nums[2], nums[3]),
			strconv.Itoa(nums[4]*256+nums[5]))
		ss.reply(200, "PORT command successful")
	case "EPRT":
		// EPRT <d><proto><d><addr><d><port><d>, proto 1=IPv4 2=IPv6.
		if len(arg) < 2 {
			ss.reply(501, "Bad EPRT argument")
			break
		}
		delim := arg[:1]
		parts := strings.Split(arg, delim)
		// ["", proto, addr, port, ""]
		if len(parts) != 5 || (parts[1] != "1" && parts[1] != "2") || net.ParseIP(parts[2]) == nil {
			ss.reply(501, "Bad EPRT argument")
			break
		}
		port, err := strconv.Atoi(parts[3])
		if err != nil || port < 1 || port > 65535 {
			ss.reply(501, "Bad EPRT port")
			break
		}
		if ss.dataLn != nil {
			ss.dataLn.Close()
			ss.dataLn = nil
		}
		ss.activeAddr = net.JoinHostPort(parts[2], parts[3])
		ss.reply(200, "EPRT command successful")
	case "REST":
		n, err := strconv.ParseInt(arg, 10, 64)
		if err != nil || n < 0 {
			ss.reply(501, "Bad REST offset")
			break
		}
		ss.restOffset = n
		ss.reply(350, fmt.Sprintf("Restarting at %d", n))
	case "MLST":
		p := ss.cwd
		if arg != "" {
			p = ss.resolve(arg)
		}
		facts, ok := s.mlstFacts(p, ss.mlstSel)
		if !ok {
			ss.reply(550, "Not found")
			break
		}
		fmt.Fprintf(ss.w, "250-Listing %s\r\n %s %s\r\n250 End\r\n", p, facts, p)
		ss.w.Flush()
	case "MLSD":
		if !ss.authed {
			ss.reply(530, "Not logged in")
			break
		}
		target := ss.cwd
		if arg != "" {
			target = ss.resolve(arg)
		}
		ss.reply(150, "Opening data connection")
		dc, err := ss.openData()
		if err != nil {
			ss.reply(425, "Cannot open data connection")
			break
		}
		dw, closeDW := ss.wrapDataWriter(dc)
		for _, name := range s.listDir(target) {
			facts, _ := s.mlstFacts(path.Join(target, name), ss.mlstSel)
			fmt.Fprintf(dw, "%s %s\r\n", facts, name)
		}
		closeDW()
		dc.Close()
		ss.reply(226, "Transfer complete")
	case "PWD", "XPWD":
		ss.reply(257, fmt.Sprintf("%q is current directory", ss.cwd))
	case "CWD", "XCWD":
		p := ss.resolve(arg)
		s.mu.Lock()
		ok := s.dirs[p]
		s.mu.Unlock()
		if ok || s.h != nil {
			ss.cwd = p
			ss.reply(250, "Directory changed")
		} else {
			ss.reply(550, "Failed to change directory")
		}
	case "CDUP", "XCUP":
		ss.cwd = path.Dir(ss.cwd)
		ss.reply(250, "Directory changed")
	case "PASV":
		ss.activeAddr = ""
		if ss.dataLn != nil {
			ss.dataLn.Close()
		}
		host, _, _ := net.SplitHostPort(ss.c.LocalAddr().String())
		ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
		if err != nil {
			ss.reply(425, "Cannot open data connection")
			break
		}
		ss.dataLn = ln
		_, portStr, _ := net.SplitHostPort(ln.Addr().String())
		port, _ := strconv.Atoi(portStr)
		ip := strings.ReplaceAll(host, ".", ",")
		ss.reply(227, fmt.Sprintf("Entering Passive Mode (%s,%d,%d)", ip, port/256, port%256))
	case "EPSV":
		ss.activeAddr = ""
		if ss.dataLn != nil {
			ss.dataLn.Close()
		}
		host, _, _ := net.SplitHostPort(ss.c.LocalAddr().String())
		ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
		if err != nil {
			ss.reply(425, "Cannot open data connection")
			break
		}
		ss.dataLn = ln
		_, portStr, _ := net.SplitHostPort(ln.Addr().String())
		ss.reply(229, fmt.Sprintf("Entering Extended Passive Mode (|||%s|)", portStr))
	case "LIST", "NLST":
		if !ss.authed {
			ss.reply(530, "Not logged in")
			break
		}
		target := ss.cwd
		if arg != "" && !strings.HasPrefix(arg, "-") {
			target = ss.resolve(arg)
		}
		ss.reply(150, "Opening data connection")
		dc, err := ss.openData()
		if err != nil {
			ss.reply(425, "Cannot open data connection")
			break
		}
		dw, closeDW := ss.wrapDataWriter(dc)
		for _, name := range s.listDir(target) {
			full := path.Join(target, name)
			s.mu.Lock()
			isDir := s.dirs[full]
			size := len(s.data[full])
			s.mu.Unlock()
			if cmd == "NLST" {
				fmt.Fprintf(dw, "%s\r\n", name)
			} else if isDir {
				fmt.Fprintf(dw, "drwxr-xr-x 2 owner group 4096 Jan  1 00:00 %s\r\n", name)
			} else {
				fmt.Fprintf(dw, "-rw-r--r-- 1 owner group %d Jan  1 00:00 %s\r\n", size, name)
			}
		}
		closeDW()
		dc.Close()
		ss.reply(226, "Transfer complete")
	case "RETR":
		if !ss.authed {
			ss.reply(530, "Not logged in")
			break
		}
		data, ok := s.readFile(ss.resolve(arg))
		if !ok {
			ss.reply(550, "File not found")
			break
		}
		if ss.restOffset > int64(len(data)) {
			ss.restOffset = 0
			ss.reply(554, "REST offset beyond end of file")
			break
		}
		data = data[ss.restOffset:]
		ss.restOffset = 0
		ss.reply(150, "Opening data connection")
		dc, err := ss.openData()
		if err != nil {
			ss.reply(425, "Cannot open data connection")
			break
		}
		dw, closeDW := ss.wrapDataWriter(dc)
		dw.Write(data)
		closeDW()
		dc.Close()
		ss.reply(226, "Transfer complete")
	case "STOR":
		if !ss.authed {
			ss.reply(530, "Not logged in")
			break
		}
		ss.reply(150, "Opening data connection")
		dc, err := ss.openData()
		if err != nil {
			ss.reply(425, "Cannot open data connection")
			break
		}
		data, err := io.ReadAll(io.LimitReader(ss.wrapDataReader(dc), s.opts.MaxBody+1))
		dc.Close()
		if err != nil || int64(len(data)) > s.opts.MaxBody {
			ss.restOffset = 0
			ss.reply(552, "Transfer aborted")
			break
		}
		if ss.restOffset > 0 {
			// Resume: keep existing bytes before the offset, replace
			// everything from the offset on.
			existing, _ := s.readFile(ss.resolve(arg))
			if ss.restOffset < int64(len(existing)) {
				existing = existing[:ss.restOffset]
			}
			for int64(len(existing)) < ss.restOffset {
				existing = append(existing, 0)
			}
			data = append(existing, data...)
			ss.restOffset = 0
		}
		s.writeFile(ss.resolve(arg), data)
		ss.reply(226, "Transfer complete")
	case "DELE":
		p := ss.resolve(arg)
		if s.h != nil {
			s.call("file.delete", p, nil)
		}
		s.mu.Lock()
		_, ok := s.data[p]
		delete(s.data, p)
		delete(s.mods, p)
		delete(s.creates, p)
		delete(s.ids, p)
		s.mu.Unlock()
		if ok || s.h != nil {
			ss.reply(250, "Deleted")
		} else {
			ss.reply(550, "File not found")
		}
	case "MKD", "XMKD":
		p := ss.resolve(arg)
		if s.h != nil {
			s.call("file.mkdir", p, nil)
		}
		s.mu.Lock()
		s.dirs[p] = true
		if _, ok := s.creates[p]; !ok {
			s.creates[p] = time.Now().UTC()
		}
		if s.ids[p] == 0 {
			s.nextID++
			s.ids[p] = s.nextID
		}
		s.mu.Unlock()
		ss.reply(257, fmt.Sprintf("%q created", p))
	case "RMD", "XRMD":
		p := ss.resolve(arg)
		s.mu.Lock()
		delete(s.dirs, p)
		delete(s.creates, p)
		delete(s.ids, p)
		s.mu.Unlock()
		ss.reply(250, "Removed")
	case "SIZE":
		if data, ok := s.readFile(ss.resolve(arg)); ok {
			ss.reply(213, strconv.Itoa(len(data)))
		} else {
			ss.reply(550, "File not found")
		}
	case "QUIT":
		ss.reply(221, "Goodbye")
		return true
	default:
		ss.reply(502, "Command not implemented")
	}
	return false
}

func splitCmd(line string) (string, string) {
	parts := strings.SplitN(strings.TrimSpace(line), " ", 2)
	cmd := strings.ToUpper(parts[0])
	arg := ""
	if len(parts) == 2 {
		arg = strings.TrimSpace(parts[1])
	}
	return cmd, arg
}

func readLine(r *bufio.Reader) (string, error) {
	var sb strings.Builder
	for {
		b, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		if b == '\n' {
			return strings.TrimRight(sb.String(), "\r"), nil
		}
		sb.WriteByte(b)
		if sb.Len() > 64<<10 {
			return "", fmt.Errorf("line too long")
		}
	}
}
