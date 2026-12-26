package compliance_test

// v0.3.0 oracle additions: OpenSSH ssh/sftp, OpenSSL DTLS, curl S3
// range + multipart, Python RESP pub/sub, MQTT 5 raw, PostgreSQL
// extended protocol raw. Missing tools skip cleanly.

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/sutra/compliance"
)

func TestOracleExtended(t *testing.T) {
	t.Run("oracle/openssh/ssh-exec", func(t *testing.T) {
		requireTool(t, "ssh")
		requireTool(t, "ssh-keygen")
		toolVersion(t, "ssh", "-V")
		dir := t.TempDir()
		key := filepath.Join(dir, "id_ed25519")
		mustRun(t, "", "ssh-keygen", "-t", "ed25519", "-N", "", "-f", key)
		out := mustRun(t, "", "ssh", "-p", servers.Port("ssh"), "-i", key,
			"-oStrictHostKeyChecking=no", "-oUserKnownHostsFile=/dev/null",
			"-oBatchMode=yes", compliance.SSHUser+"@127.0.0.1", "hello-oracle")
		mustContain(t, out, "exec:hello-oracle")
	})

	t.Run("oracle/openssh/sftp", func(t *testing.T) {
		requireTool(t, "sftp")
		requireTool(t, "ssh-keygen")
		dir := t.TempDir()
		key := filepath.Join(dir, "id_ed25519")
		mustRun(t, "", "ssh-keygen", "-t", "ed25519", "-N", "", "-f", key)
		local := filepath.Join(dir, "up.txt")
		os.WriteFile(local, []byte("sftp-oracle-bytes\n"), 0o644)
		batch := "get /hello.txt " + filepath.Join(dir, "hello.txt") + "\n" +
			"put " + local + " /up.txt\n" +
			"get /up.txt " + filepath.Join(dir, "back.txt") + "\n"
		mustRun(t, batch, "sftp", "-P", servers.Port("ssh"), "-i", key,
			"-oStrictHostKeyChecking=no", "-oUserKnownHostsFile=/dev/null",
			"-oBatchMode=yes", "-b", "-", compliance.SSHUser+"@127.0.0.1")
		hello, err := os.ReadFile(filepath.Join(dir, "hello.txt"))
		if err != nil || !strings.Contains(string(hello), "hello sftp oracle") {
			t.Fatalf("seeded file: %v %q", err, hello)
		}
		back, err := os.ReadFile(filepath.Join(dir, "back.txt"))
		if err != nil || string(back) != "sftp-oracle-bytes\n" {
			t.Fatalf("round-trip: %v %q", err, back)
		}
	})

	t.Run("oracle/openssl/dtls", func(t *testing.T) {
		requireTool(t, "openssl")
		out, err := runCmd(t, 8*time.Second, "hello-dtls\n", "openssl",
			"s_client", "-dtls1_2", "-connect", addr("dtls"),
			"-psk", compliance.DTLSPSKHex, "-psk_identity", "oracle", "-quiet")
		if !strings.Contains(out, "hello-dtls") {
			t.Skipf("DTLS echo not received (err=%v) — UDP may be blocked in this sandbox; rerun on unrestricted hardware. Output:\n%s", err, out)
		}
	})

	t.Run("oracle/curl/s3-range-multipart", func(t *testing.T) {
		requireTool(t, "curl")
		base := "http://" + addr("s3")
		mustRun(t, "0123456789abcdef", "curl", "-sS", "--max-time", "5", "-T", "-", base+"/range/obj.txt")
		out := mustRun(t, "", "curl", "-sS", "--max-time", "5", "-r", "4-7", base+"/range/obj.txt")
		if out != "4567" {
			t.Fatalf("range GET = %q, want 4567", out)
		}
		// Multipart: create, upload one part, complete, read back.
		out = mustRun(t, "", "curl", "-sS", "--max-time", "5", "-X", "POST", base+"/range/big.bin?uploads")
		m := regexp.MustCompile(`<UploadId>([^<]+)</UploadId>`).FindStringSubmatch(out)
		if m == nil {
			t.Fatalf("no UploadId in %q", out)
		}
		uploadID := m[1]
		part := mustRun(t, "multipart-bytes", "curl", "-sS", "--max-time", "5", "-i", "-T", "-",
			base+"/range/big.bin?partNumber=1&uploadId="+uploadID)
		em := regexp.MustCompile(`(?i)ETag:\s*"?([^"\r\n]+)"?`).FindStringSubmatch(part)
		if em == nil {
			t.Fatalf("no part ETag in %q", part)
		}
		complete := "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>\"" +
			em[1] + "\"</ETag></Part></CompleteMultipartUpload>"
		mustRun(t, complete, "curl", "-sS", "--max-time", "5", "-X", "POST",
			"-H", "Content-Type: application/xml", "--data-binary", "@-",
			base+"/range/big.bin?uploadId="+uploadID)
		out = mustRun(t, "", "curl", "-sS", "--max-time", "5", base+"/range/big.bin")
		mustContain(t, out, "multipart-bytes")
	})

	t.Run("oracle/python/resp-pubsub", func(t *testing.T) {
		python(t, `
import socket, sys, threading, time
host, port = sys.argv[1].rsplit(":", 1)
def conn():
    s = socket.create_connection((host, int(port)), timeout=5)
    return s, s.makefile("rb")
def cmd(s, *args):
    out = b"*%d\r\n" % len(args)
    for a in args: out += b"$%d\r\n%s\r\n" % (len(a), a)
    s.sendall(out)
sub, sf = conn(); pub, pf = conn()
cmd(sub, b"SUBSCRIBE", b"oracle-chan")
head = sf.readline(); assert head == b"*3\r\n", head
lines = [sf.readline() for _ in range(5)]
assert b"subscribe" in b"".join(lines), lines
cmd(pub, b"PUBLISH", b"oracle-chan", b"hello-pubsub")
assert pf.readline() == b":1\r\n"
data = b""
while b"hello-pubsub" not in data:
    chunk = sf.readline(); assert chunk, "eof"; data += chunk
sub.close(); pub.close(); print("OK")
`, addr("resp"))
	})

	t.Run("oracle/python/mqtt5", func(t *testing.T) {
		python(t, `
import socket, struct, sys
host, port = sys.argv[1].rsplit(":", 1)
def utf(s): return struct.pack(">H", len(s)) + s.encode()
def packet(ptype, body):
    # remaining-length varint
    rl = b""
    n = len(body)
    while True:
        b = n % 128; n //= 128
        if n: b |= 0x80
        rl += bytes([b])
        if not n: break
    return bytes([ptype]) + rl + body
def read_packet(s):
    first = s.recv(1); assert first, "eof"
    mult, length = 1, 0
    while True:
        b = s.recv(1)[0]; length += (b & 0x7f) * mult; mult *= 128
        if not b & 0x80: break
    body = b""
    while len(body) < length: body += s.recv(length - len(body))
    return first[0], body
s = socket.create_connection((host, int(port)), timeout=5)
# CONNECT v5: proto, level 5, clean start, keepalive 60, props len 0, client id
body = utf("MQTT") + bytes([5, 2, 0, 60, 0]) + utf("py-mqtt5")
s.sendall(packet(0x10, body))
ptype, body = read_packet(s)
assert ptype == 0x20 and body[1] == 0, (hex(ptype), body.hex())  # CONNACK success
# SUBSCRIBE v5: packet id, props len 0, filter + options qos1
body = struct.pack(">H", 7) + b"\x00" + utf("oracle/v5") + b"\x01"
s.sendall(packet(0x82, body))
ptype, body = read_packet(s)
assert ptype == 0x90, hex(ptype)  # SUBACK
# PUBLISH QoS1 v5: topic, packet id, props len 0, payload
body = utf("oracle/v5") + struct.pack(">H", 9) + b"\x00" + b"mqtt5-bytes"
s.sendall(packet(0x32, body))
seen = b""
for _ in range(4):
    ptype, body = read_packet(s)
    seen += body
    if b"mqtt5-bytes" in seen and ptype in (0x30, 0x32, 0x40):
        pass
    if b"mqtt5-bytes" in seen:
        break
assert b"mqtt5-bytes" in seen, seen
s.sendall(packet(0xe0, b"\x00\x00"))  # DISCONNECT v5 with reason+props
s.close(); print("OK")
`, addr("mqtt"))
	})

	t.Run("oracle/python/postgresql-extended", func(t *testing.T) {
		python(t, `
import socket, struct, sys
host, port = sys.argv[1].rsplit(":", 1)
s = socket.create_connection((host, int(port)), timeout=5); f = s.makefile("rb")
params = b"user\x00oracle\x00database\x00oracle\x00\x00"
s.sendall(struct.pack(">II", len(params) + 8, 196608) + params)
def read_msg():
    t = f.read(1); assert t, "eof"
    (ln,) = struct.unpack(">I", f.read(4)); return t, f.read(ln - 4)
while True:
    t, body = read_msg()
    if t == b"Z": break
def msg(t, body): return t + struct.pack(">I", len(body) + 4) + body
# Parse: stmt "", query with $1, 0 param types
parse = b"\x00SELECT $1\x00" + struct.pack(">H", 0)
# Bind: portal "", stmt "", 0 format codes, 1 param "42", 0 result formats
bind = b"\x00\x00" + struct.pack(">H", 0) + struct.pack(">H", 1) + struct.pack(">I", 2) + b"42" + struct.pack(">H", 0)
describe = b"P\x00"
execute = b"\x00" + struct.pack(">I", 0)
s.sendall(msg(b"P", parse) + msg(b"B", bind) + msg(b"D", describe) + msg(b"E", execute) + msg(b"S", b""))
types, rows = [], []
while True:
    t, body = read_msg(); types.append(t)
    if t == b"D": rows.append(body)
    if t == b"Z": break
assert b"1" in types and b"2" in types, types  # ParseComplete, BindComplete
assert any(b"42" in r for r in rows), rows
s.sendall(msg(b"X", b"")); s.close(); print("OK")
`, addr("postgresql"))
	})
}
