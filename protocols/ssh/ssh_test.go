package ssh

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oarkflow/sutra/protocols/sftp"
)

// --- helpers ---------------------------------------------------------------

func requireBin(t *testing.T, name string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("%s not available: %v", name, err)
	}
	return p
}

func startServer(t *testing.T, srv *Server) (host, port string) {
	t.Helper()
	ln, err := Serve("127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	host, port, err = net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return host, port
}

// genKey creates an ed25519 keypair with ssh-keygen and returns the private
// key path and parsed public key.
func genKey(t *testing.T) (string, ed25519.PublicKey) {
	t.Helper()
	keygen := requireBin(t, "ssh-keygen")
	keyPath := filepath.Join(t.TempDir(), "id_ed25519")
	cmd := exec.Command(keygen, "-t", "ed25519", "-N", "", "-f", keyPath, "-q")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v: %s", err, out)
	}
	pub, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(pub))
	if len(fields) < 2 {
		t.Fatalf("bad .pub: %q", pub)
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		t.Fatal(err)
	}
	key, ok := parseEd25519Blob(fields[0], blob)
	if !ok {
		t.Fatalf("cannot parse generated public key %q", pub)
	}
	return keyPath, key
}

func baseSSHArgs(port string) []string {
	return []string{
		"-p", port,
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "LogLevel=ERROR",
		"-o", "ConnectTimeout=10",
	}
}

type runResult struct {
	stdout []byte
	stderr []byte
	code   int
}

func runCmd(t *testing.T, timeout time.Duration, stdin []byte, env []string, name string, args ...string) runResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	if env != nil {
		cmd.Env = env
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	res := runResult{stdout: stdout.Bytes(), stderr: stderr.Bytes()}
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			res.code = ee.ExitCode()
		} else {
			t.Fatalf("%s %v: %v\nstdout: %s\nstderr: %s", name, args, err, stdout.Bytes(), stderr.Bytes())
		}
	}
	if ctx.Err() != nil {
		t.Fatalf("%s %v timed out\nstdout: %s\nstderr: %s", name, args, stdout.Bytes(), stderr.Bytes())
	}
	return res
}

func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*31 + i>>8)
	}
	return b
}

// --- oracle: ssh exec with publickey auth ----------------------------------

func TestOracleSSHExecPublicKey(t *testing.T) {
	sshBin := requireBin(t, "ssh")
	keyPath, wantKey := genKey(t)
	var gotKey ed25519.PublicKey
	_, port := startServer(t, &Server{
		PublicKeyAuth: func(user string, key ed25519.PublicKey) bool {
			gotKey = key
			return user == "tester" && key.Equal(wantKey)
		},
		ExecHandler: func(cmd string, ch *Channel) {
			fmt.Fprintf(ch, "cmd=%s user=%s env=%s\n", cmd, ch.User(), ch.Env("FOO"))
			fmt.Fprint(ch.Stderr(), "oops\n")
			ch.SendExitStatus(7)
		},
	})
	args := append(baseSSHArgs(port),
		"-i", keyPath, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
		"-o", "SendEnv=FOO",
		"tester@127.0.0.1", "echo hi")
	res := runCmd(t, 30*time.Second, nil, append(os.Environ(), "FOO=bar"), sshBin, args...)
	if res.code != 7 {
		t.Fatalf("exit code = %d, want 7\nstdout: %s\nstderr: %s", res.code, res.stdout, res.stderr)
	}
	if string(res.stdout) != "cmd=echo hi user=tester env=bar\n" {
		t.Fatalf("stdout = %q", res.stdout)
	}
	if !strings.Contains(string(res.stderr), "oops") {
		t.Fatalf("stderr = %q, want oops", res.stderr)
	}
	if gotKey == nil || !gotKey.Equal(wantKey) {
		t.Fatalf("PublicKeyAuth key = %v, want generated key", gotKey)
	}
}

// --- oracle: ssh password + keyboard-interactive via SSH_ASKPASS -----------

func TestOracleSSHPasswordAuth(t *testing.T) {
	sshBin := requireBin(t, "ssh")
	_, port := startServer(t, &Server{
		PasswordAuth: func(user, pass string) bool {
			return user == "tester" && pass == "s3cret"
		},
		ExecHandler: func(cmd string, ch *Channel) {
			fmt.Fprint(ch, "password-ok\n")
		},
	})
	askpass := filepath.Join(t.TempDir(), "askpass.sh")
	if err := os.WriteFile(askpass, []byte("#!/bin/sh\nprintf %s \"$TEST_PW\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"password", "keyboard-interactive"} {
		t.Run(method, func(t *testing.T) {
			env := append(os.Environ(),
				"SSH_ASKPASS="+askpass,
				"SSH_ASKPASS_REQUIRE=force",
				"DISPLAY=:0",
				"TEST_PW=s3cret",
			)
			args := append(baseSSHArgs(port),
				"-o", "PreferredAuthentications="+method,
				"-o", "PubkeyAuthentication=no",
				"-o", "NumberOfPasswordPrompts=1",
				"tester@127.0.0.1", "true")
			res := runCmd(t, 30*time.Second, nil, env, sshBin, args...)
			if res.code != 0 || string(res.stdout) != "password-ok\n" {
				t.Fatalf("code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
			}
		})
	}
	t.Run("wrong-password", func(t *testing.T) {
		env := append(os.Environ(),
			"SSH_ASKPASS="+askpass,
			"SSH_ASKPASS_REQUIRE=force",
			"DISPLAY=:0",
			"TEST_PW=wrong",
		)
		args := append(baseSSHArgs(port),
			"-o", "PreferredAuthentications=password",
			"-o", "PubkeyAuthentication=no",
			"-o", "NumberOfPasswordPrompts=1",
			"tester@127.0.0.1", "true")
		res := runCmd(t, 30*time.Second, nil, env, sshBin, args...)
		if res.code == 0 {
			t.Fatalf("wrong password accepted: stdout=%q", res.stdout)
		}
	})
}

// --- oracle: rekey + window flow under load --------------------------------

func TestOracleSSHRekeyAndWindow(t *testing.T) {
	sshBin := requireBin(t, "ssh")
	keyPath, wantKey := genKey(t)
	upload := pattern(256 << 10)
	download := pattern(512 << 10)
	var gotUpload []byte
	_, port := startServer(t, &Server{
		PublicKeyAuth: func(user string, key ed25519.PublicKey) bool {
			return key.Equal(wantKey)
		},
		ExecHandler: func(cmd string, ch *Channel) {
			gotUpload, _ = io.ReadAll(ch)
			ch.Write(download)
		},
	})
	args := append(baseSSHArgs(port),
		"-i", keyPath, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
		"-o", "RekeyLimit=16k",
		"tester@127.0.0.1", "cat")
	res := runCmd(t, 60*time.Second, upload, nil, sshBin, args...)
	if res.code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", res.code, res.stderr)
	}
	if !bytes.Equal(res.stdout, download) {
		t.Fatalf("download mismatch: got %d bytes, want %d", len(res.stdout), len(download))
	}
	if !bytes.Equal(gotUpload, upload) {
		t.Fatalf("upload mismatch: got %d bytes, want %d", len(gotUpload), len(upload))
	}
}

// --- oracle: shell with pty -------------------------------------------------

func TestOracleSSHShellPTY(t *testing.T) {
	sshBin := requireBin(t, "ssh")
	keyPath, wantKey := genKey(t)
	_, port := startServer(t, &Server{
		PublicKeyAuth: func(user string, key ed25519.PublicKey) bool {
			return key.Equal(wantKey)
		},
		ShellHandler: func(ch *Channel) {
			fmt.Fprint(ch, "shell-ready\n")
			line, _ := bufio.NewReader(ch).ReadString('\n')
			fmt.Fprintf(ch, "got:%s\n", strings.TrimRight(line, "\r\n"))
		},
	})
	args := append(baseSSHArgs(port),
		"-tt",
		"-i", keyPath, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
		"tester@127.0.0.1")
	res := runCmd(t, 30*time.Second, []byte("hello\n"), nil, sshBin, args...)
	out := string(res.stdout)
	if res.code != 0 || !strings.Contains(out, "shell-ready") || !strings.Contains(out, "got:hello") {
		t.Fatalf("code=%d stdout=%q stderr=%q", res.code, out, res.stderr)
	}
}

// --- oracle: sftp put/get through the subsystem -----------------------------

func TestOracleSFTPPutGet(t *testing.T) {
	sftpBin := requireBin(t, "sftp")
	keyPath, wantKey := genKey(t)
	fs := newMemFS()
	_, port := startServer(t, &Server{
		PublicKeyAuth: func(user string, key ed25519.PublicKey) bool {
			return key.Equal(wantKey)
		},
		SubsystemHandler: func(name string, ch *Channel) {
			if name == "sftp" {
				fs.serve(ch)
			}
		},
	})
	data := pattern(3 << 20) // exercises window adjust in both directions
	dir := t.TempDir()
	localUp := filepath.Join(dir, "upload.bin")
	localDown := filepath.Join(dir, "download.bin")
	if err := os.WriteFile(localUp, data, 0o644); err != nil {
		t.Fatal(err)
	}
	batch := fmt.Sprintf("put %s /upload.bin\nls -l /\nget /upload.bin %s\n", localUp, localDown)
	args := []string{
		"-P", port,
		"-i", keyPath,
		"-o", "IdentitiesOnly=yes",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "LogLevel=ERROR",
		"-b", "-",
		"tester@127.0.0.1",
	}
	res := runCmd(t, 60*time.Second, []byte(batch), nil, sftpBin, args...)
	if res.code != 0 {
		t.Fatalf("sftp exit code = %d\nstdout: %s\nstderr: %s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(string(res.stdout), "upload.bin") {
		t.Fatalf("sftp ls output missing upload.bin: %q", res.stdout)
	}
	fs.mu.Lock()
	stored := fs.files["/upload.bin"]
	fs.mu.Unlock()
	if !bytes.Equal(stored, data) {
		t.Fatalf("stored file mismatch: got %d bytes, want %d", len(stored), len(data))
	}
	down, err := os.ReadFile(localDown)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(down, data) {
		t.Fatalf("downloaded file mismatch: got %d bytes, want %d", len(down), len(data))
	}
}

// --- unit tests --------------------------------------------------------------

func TestBannerAndBadHostKey(t *testing.T) {
	_, port := startServer(t, &Server{})
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimRight(line, "\r\n") != serverVersion {
		t.Fatalf("banner = %q, want %q", line, serverVersion)
	}
	if _, err := Serve("127.0.0.1:0", &Server{HostKey: ed25519.PrivateKey{1, 2, 3}}); err == nil {
		t.Fatal("Serve accepted a bad host key")
	}
	if !strings.Contains(Definition, "tier: C") || !strings.Contains(Definition, "oracle: OpenSSH") {
		t.Fatal("Definition missing tier/oracle")
	}
}

func TestMpintAndNameList(t *testing.T) {
	var b bytes.Buffer
	putMpint(&b, []byte{0x00, 0x80, 0x01})
	if want := []byte{0, 0, 0, 3, 0, 0x80, 0x01}; !bytes.Equal(b.Bytes(), want) {
		t.Fatalf("mpint = % x, want % x", b.Bytes(), want)
	}
	b.Reset()
	putMpint(&b, []byte{0x00, 0x00})
	if want := []byte{0, 0, 0, 0}; !bytes.Equal(b.Bytes(), want) {
		t.Fatalf("mpint zero = % x, want % x", b.Bytes(), want)
	}
	if !nameListHas("a,b,c", "b") || nameListHas("a,b,c", "bc") || nameListHas("", "a") {
		t.Fatal("nameListHas wrong")
	}
}

// --- minimal in-memory SFTP server for the subsystem test -------------------
// Built on the protocols/sftp packet codec (EncodePacket/ReadPacket/
// WritePacket/EncodeStatus/EncodeAttrs). That package's server speaks raw
// SFTP over TCP and exposes no per-connection handler, so the file logic
// lives here; the codec is shared.
//
// NOTE: several protocols/sftp packet-type constants disagree with
// SFTP v3 / OpenSSH (verified against the real sftp client below):
// PktStat=16/PktRename=17 should be REALPATH=16, STAT=17, RENAME=18, and
// PktAttrs=104/PktName=105 should be NAME=104, ATTRS=105. This test uses
// the correct literal values; fixing the constants is outside this
// package's scope.

type memFS struct {
	mu      sync.Mutex
	files   map[string][]byte
	dirs    map[string]bool
	handles map[string]*memHandle
	next    int
}

type memHandle struct {
	path   string
	isDir  bool
	listed bool
}

func newMemFS() *memFS {
	return &memFS{
		files:   map[string][]byte{},
		dirs:    map[string]bool{"/": true},
		handles: map[string]*memHandle{},
	}
}

type cursor struct {
	b   []byte
	off int
	err bool
}

func (c *cursor) u32() uint32 {
	if c.err || len(c.b)-c.off < 4 {
		c.err = true
		return 0
	}
	v := binary.BigEndian.Uint32(c.b[c.off:])
	c.off += 4
	return v
}

func (c *cursor) u64() uint64 {
	if c.err || len(c.b)-c.off < 8 {
		c.err = true
		return 0
	}
	v := binary.BigEndian.Uint64(c.b[c.off:])
	c.off += 8
	return v
}

func (c *cursor) str() string {
	n := c.u32()
	if c.err || uint64(len(c.b)-c.off) < uint64(n) {
		c.err = true
		return ""
	}
	s := string(c.b[c.off : c.off+int(n)])
	c.off += int(n)
	return s
}

func (c *cursor) bytes() []byte { return []byte(c.str()) }

func cleanSFTPPath(p string) string {
	if p == "" || p == "." {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return path.Clean(p)
}

func dirAttrs() []byte {
	var b bytes.Buffer
	putUint32(&b, 0x1|0x4) // size + permissions
	var sz [8]byte
	b.Write(sz[:])
	putUint32(&b, 0o040755)
	return b.Bytes()
}

func (fs *memFS) isDirLocked(p string) bool {
	if fs.dirs[p] {
		return true
	}
	prefix := p + "/"
	for name := range fs.files {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func (fs *memFS) serve(ch *Channel) {
	for {
		pkt, err := sftp.ReadPacket(ch)
		if err != nil {
			return
		}
		if pkt.Type == sftp.PktInit {
			var b bytes.Buffer
			putUint32(&b, 3)
			if sftp.WritePacket(ch, sftp.PktVersion, b.Bytes()) != nil {
				return
			}
			continue
		}
		c := &cursor{b: pkt.Payload}
		reqID := c.u32()
		status := func(code uint32, msg string) bool {
			return sftp.WritePacket(ch, sftp.PktStatus, sftp.EncodeStatus(reqID, code, msg)) == nil
		}
		nameReply := func(names []struct {
			name, long string
			attrs      []byte
		}) bool {
			var b bytes.Buffer
			putUint32(&b, reqID)
			putUint32(&b, uint32(len(names)))
			for _, n := range names {
				putString(&b, []byte(n.name))
				putString(&b, []byte(n.long))
				b.Write(n.attrs)
			}
			return sftp.WritePacket(ch, 104, b.Bytes()) == nil // NAME=104
		}
		ok := true
		switch pkt.Type {
		case sftp.PktOpen:
			name := cleanSFTPPath(c.str())
			pflags := c.u32()
			fs.mu.Lock()
			_, exists := fs.files[name]
			switch {
			case c.err:
				ok = status(sftp.StatusBadMessage, "malformed")
			case !exists && pflags&sftp.FlagCreat == 0:
				ok = status(sftp.StatusNoSuchFile, "no such file")
			default:
				if !exists || pflags&sftp.FlagTrunc != 0 {
					fs.files[name] = nil
				}
				fs.next++
				id := fmt.Sprintf("h%d", fs.next)
				fs.handles[id] = &memHandle{path: name}
				var b bytes.Buffer
				putUint32(&b, reqID)
				putString(&b, []byte(id))
				ok = sftp.WritePacket(ch, sftp.PktHandle, b.Bytes()) == nil
			}
			fs.mu.Unlock()
		case sftp.PktRead:
			id := c.str()
			offset := c.u64()
			length := c.u32()
			fs.mu.Lock()
			hd, found := fs.handles[id]
			var data []byte
			if found && !hd.isDir {
				content := fs.files[hd.path]
				if offset < uint64(len(content)) {
					end := offset + uint64(length)
					if end > uint64(len(content)) {
						end = uint64(len(content))
					}
					data = append([]byte(nil), content[offset:end]...)
				}
			}
			fs.mu.Unlock()
			switch {
			case c.err || !found:
				ok = status(sftp.StatusFailure, "bad handle")
			case len(data) == 0:
				ok = status(sftp.StatusEOF, "eof")
			default:
				var b bytes.Buffer
				putUint32(&b, reqID)
				putString(&b, data)
				ok = sftp.WritePacket(ch, sftp.PktData, b.Bytes()) == nil
			}
		case sftp.PktWrite:
			id := c.str()
			offset := c.u64()
			data := c.bytes()
			fs.mu.Lock()
			hd, found := fs.handles[id]
			if found && !hd.isDir && !c.err {
				content := fs.files[hd.path]
				end := offset + uint64(len(data))
				if end > uint64(len(content)) {
					grown := make([]byte, end)
					copy(grown, content)
					content = grown
				}
				copy(content[offset:], data)
				fs.files[hd.path] = content
			}
			fs.mu.Unlock()
			if c.err || !found {
				ok = status(sftp.StatusFailure, "bad handle")
			} else {
				ok = status(sftp.StatusOK, "ok")
			}
		case sftp.PktClose:
			id := c.str()
			fs.mu.Lock()
			_, found := fs.handles[id]
			delete(fs.handles, id)
			fs.mu.Unlock()
			if found {
				ok = status(sftp.StatusOK, "ok")
			} else {
				ok = status(sftp.StatusFailure, "bad handle")
			}
		case 17, sftp.PktLstat: // STAT=17 (see note above), LSTAT
			name := cleanSFTPPath(c.str())
			fs.mu.Lock()
			content, isFile := fs.files[name]
			isDir := !isFile && fs.isDirLocked(name)
			fs.mu.Unlock()
			switch {
			case isFile:
				var b bytes.Buffer
				putUint32(&b, reqID)
				b.Write(sftp.EncodeAttrs(uint64(len(content))))
				ok = sftp.WritePacket(ch, 105, b.Bytes()) == nil // ATTRS=105
			case isDir:
				var b bytes.Buffer
				putUint32(&b, reqID)
				b.Write(dirAttrs())
				ok = sftp.WritePacket(ch, 105, b.Bytes()) == nil // ATTRS=105
			default:
				ok = status(sftp.StatusNoSuchFile, "no such file")
			}
		case sftp.PktFstat:
			id := c.str()
			fs.mu.Lock()
			hd, found := fs.handles[id]
			var size uint64
			if found {
				size = uint64(len(fs.files[hd.path]))
			}
			fs.mu.Unlock()
			if !found {
				ok = status(sftp.StatusFailure, "bad handle")
			} else {
				var b bytes.Buffer
				putUint32(&b, reqID)
				b.Write(sftp.EncodeAttrs(size))
				ok = sftp.WritePacket(ch, 105, b.Bytes()) == nil // ATTRS=105
			}
		case 9, 10: // SETSTAT, FSETSTAT: accept and ignore
			ok = status(sftp.StatusOK, "ok")
		case sftp.PktRemove:
			name := cleanSFTPPath(c.str())
			fs.mu.Lock()
			_, found := fs.files[name]
			delete(fs.files, name)
			fs.mu.Unlock()
			if found {
				ok = status(sftp.StatusOK, "ok")
			} else {
				ok = status(sftp.StatusNoSuchFile, "no such file")
			}
		case sftp.PktMkdir:
			name := cleanSFTPPath(c.str())
			fs.mu.Lock()
			fs.dirs[name] = true
			fs.mu.Unlock()
			ok = status(sftp.StatusOK, "ok")
		case sftp.PktRmdir:
			name := cleanSFTPPath(c.str())
			fs.mu.Lock()
			delete(fs.dirs, name)
			fs.mu.Unlock()
			ok = status(sftp.StatusOK, "ok")
		case 18: // RENAME=18
			oldName := cleanSFTPPath(c.str())
			newName := cleanSFTPPath(c.str())
			fs.mu.Lock()
			content, found := fs.files[oldName]
			if found {
				fs.files[newName] = content
				delete(fs.files, oldName)
			}
			fs.mu.Unlock()
			if found {
				ok = status(sftp.StatusOK, "ok")
			} else {
				ok = status(sftp.StatusNoSuchFile, "no such file")
			}
		case sftp.PktOpendir:
			name := cleanSFTPPath(c.str())
			fs.mu.Lock()
			if !fs.isDirLocked(name) {
				fs.mu.Unlock()
				ok = status(sftp.StatusNoSuchFile, "no such directory")
				break
			}
			fs.next++
			id := fmt.Sprintf("h%d", fs.next)
			fs.handles[id] = &memHandle{path: name, isDir: true}
			fs.mu.Unlock()
			var b bytes.Buffer
			putUint32(&b, reqID)
			putString(&b, []byte(id))
			ok = sftp.WritePacket(ch, sftp.PktHandle, b.Bytes()) == nil
		case sftp.PktReaddir:
			id := c.str()
			fs.mu.Lock()
			hd, found := fs.handles[id]
			var names []struct {
				name, long string
				attrs      []byte
			}
			if found && hd.isDir && !hd.listed {
				hd.listed = true
				prefix := hd.path
				if prefix != "/" {
					prefix += "/"
				}
				for name, content := range fs.files {
					if strings.HasPrefix(name, prefix) &&
						!strings.Contains(name[len(prefix):], "/") {
						base := path.Base(name)
						names = append(names, struct {
							name, long string
							attrs      []byte
						}{base,
							fmt.Sprintf("-rw-r--r-- 1 tester tester %d Jan  1 00:00 %s", len(content), base),
							sftp.EncodeAttrs(uint64(len(content)))})
					}
				}
			}
			fs.mu.Unlock()
			if !found || len(names) == 0 {
				ok = status(sftp.StatusEOF, "eof")
			} else {
				ok = nameReply(names)
			}
		case 16: // REALPATH
			name := cleanSFTPPath(c.str())
			fs.mu.Lock()
			attrs := dirAttrs()
			if content, isFile := fs.files[name]; isFile {
				attrs = sftp.EncodeAttrs(uint64(len(content)))
			}
			fs.mu.Unlock()
			ok = nameReply([]struct {
				name, long string
				attrs      []byte
			}{{name, name, attrs}})
		case 200: // EXTENDED
			ext := c.str()
			switch ext {
			case "realpath@openssh.com", "expand-path@openssh.com":
				name := cleanSFTPPath(c.str())
				fs.mu.Lock()
				attrs := dirAttrs()
				if content, isFile := fs.files[name]; isFile {
					attrs = sftp.EncodeAttrs(uint64(len(content)))
				}
				fs.mu.Unlock()
				ok = nameReply([]struct {
					name, long string
					attrs      []byte
				}{{name, name, attrs}})
			default:
				ok = status(sftp.StatusOpUnsupported, "extension not supported")
			}
		default:
			ok = status(sftp.StatusOpUnsupported, "operation not supported")
		}
		if !ok {
			return
		}
	}
}

// --- oracle: multiplexed channels over one connection ----------------------

func TestOracleSSHMultiplexedChannels(t *testing.T) {
	sshBin := requireBin(t, "ssh")
	keyPath, wantKey := genKey(t)
	_, port := startServer(t, &Server{
		PublicKeyAuth: func(user string, key ed25519.PublicKey) bool {
			return key.Equal(wantKey)
		},
		ExecHandler: func(cmd string, ch *Channel) {
			time.Sleep(200 * time.Millisecond) // force channel overlap
			fmt.Fprintf(ch, "cmd=%s\n", cmd)
		},
	})
	sock := filepath.Join(t.TempDir(), "ctl.sock")
	masterArgs := append(baseSSHArgs(port),
		"-M", "-S", sock, "-N",
		"-i", keyPath, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
		"tester@127.0.0.1")
	master := exec.Command(sshBin, masterArgs...)
	var masterErr bytes.Buffer
	master.Stderr = &masterErr
	if err := master.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		exec.Command(sshBin, "-S", sock, "-O", "exit", "tester@127.0.0.1").Run()
		done := make(chan error, 1)
		go func() { done <- master.Wait() }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			master.Process.Kill()
			<-done
		}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("control socket never appeared; master stderr: %s", masterErr.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	results := make([]runResult, 2)
	var wg sync.WaitGroup
	for i, cmd := range []string{"one", "two"} {
		wg.Add(1)
		go func(i int, cmd string) {
			defer wg.Done()
			args := append(baseSSHArgs(port),
				"-S", sock, "-o", "BatchMode=yes",
				"tester@127.0.0.1", cmd)
			results[i] = runCmd(t, 30*time.Second, nil, nil, sshBin, args...)
		}(i, cmd)
	}
	wg.Wait()
	for i, cmd := range []string{"one", "two"} {
		want := fmt.Sprintf("cmd=%s\n", cmd)
		if results[i].code != 0 || string(results[i].stdout) != want {
			t.Fatalf("channel %s: code=%d stdout=%q stderr=%q, want %q",
				cmd, results[i].code, results[i].stdout, results[i].stderr, want)
		}
	}
}
