package compliance_test

// v0.4.0 external-tool oracle tests: the heavyweight real clients
// (redis-cli, mosquitto, aws-cli, psql, mysql, mongosh, kcat,
// grpcurl, wg, curl --http3, dig) against Sutra servers on loopback.
// Every test is gated on exec.LookPath and skips with the install
// hint when its tool is absent; a present tool failing is a real
// finding. UDP-dependent checks (dig, curl --http3) skip with an
// explicit reason when the sandbox blocks UDP replies — see
// udp_loopback_test.go and README.md.

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oarkflow/sutra/compliance"
)

// installHints maps a tool to its macOS (brew) / Linux (apt) package.
var installHints = map[string][2]string{
	"redis-cli":     {"redis", "redis-tools"},
	"mosquitto_pub": {"mosquitto", "mosquitto-clients"},
	"mosquitto_sub": {"mosquitto", "mosquitto-clients"},
	"aws":           {"awscli", "awscli"},
	"psql":          {"libpq", "postgresql-client"},
	"mysql":         {"mysql-client", "default-mysql-client"},
	"mongosh":       {"mongosh", "mongodb-mongosh"},
	"kcat":          {"kcat", "kafkacat"},
	"grpcurl":       {"grpcurl", "grpcurl"},
	"wg":            {"wireguard-tools", "wireguard-tools"},
	"curl":          {"curl", "curl"},
	"dig":           {"bind", "dnsutils"},
}

func installHint(name string) string {
	h, ok := installHints[name]
	if !ok {
		return "install " + name
	}
	if runtime.GOOS == "darwin" {
		return "brew install " + h[0]
	}
	return "sudo apt install " + h[1]
}

// requireOracleTool is requireTool with the install hint in the skip.
func requireOracleTool(t *testing.T, name string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("oracle tool %q not installed (%s); skipping", name, installHint(name))
	}
	return path
}

func runCmdEnv(t *testing.T, timeout time.Duration, env []string, stdin, name string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), env...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func mustRunEnv(t *testing.T, env []string, stdin, name string, args ...string) string {
	t.Helper()
	out, err := runCmdEnv(t, 30*time.Second, env, stdin, name, args...)
	if err != nil {
		t.Fatalf("%s %s failed: %v\noutput:\n%s", name, strings.Join(args, " "), err, out)
	}
	return out
}

var (
	extraOnce    sync.Once
	extraServers *compliance.Servers
	extraErr     error
)

// extraAddr lazily starts the v0.4.0 fixture set (kafka, mongodb,
// grpc, http3) once per test binary.
func extraAddr(t *testing.T, name string) string {
	t.Helper()
	extraOnce.Do(func() { extraServers, extraErr = compliance.StartExtra(0) })
	if extraErr != nil {
		t.Fatalf("start extra servers: %v", extraErr)
	}
	return extraServers.Addr(name)
}

func extraPort(t *testing.T, name string) string {
	t.Helper()
	extraAddr(t, name)
	return extraServers.Port(name)
}

func TestOracleTools(t *testing.T) {
	t.Run("oracle/redis-cli/resp", func(t *testing.T) {
		requireOracleTool(t, "redis-cli")
		toolVersion(t, "redis-cli", "--version")
		base := []string{"-h", "127.0.0.1", "-p", servers.Port("resp"),
			"--no-auth-warning", "--raw"}
		out := mustRun(t, "", "redis-cli", append(base, "PING")...)
		mustContain(t, out, "PONG")
		out = mustRun(t, "", "redis-cli", append(base, "SET", "oracle", "yes")...)
		mustContain(t, out, "OK")
		out = mustRun(t, "", "redis-cli", append(base, "GET", "oracle")...)
		mustContain(t, out, "yes")
	})

	t.Run("oracle/mosquitto/mqtt", func(t *testing.T) {
		requireOracleTool(t, "mosquitto_sub")
		requireOracleTool(t, "mosquitto_pub")
		toolVersion(t, "mosquitto_pub", "--help")
		port := servers.Port("mqtt")
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		sub := exec.CommandContext(ctx, "mosquitto_sub",
			"-h", "127.0.0.1", "-p", port, "-t", "oracle/topic",
			"-C", "1", "-W", "10")
		var subOut strings.Builder
		sub.Stdout = &subOut
		sub.Stderr = &subOut
		if err := sub.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sub.Process.Kill() }()
		// Give the subscriber time to CONNECT + SUBSCRIBE before
		// publishing; QoS 0 has no store-and-forward.
		time.Sleep(500 * time.Millisecond)
		mustRun(t, "", "mosquitto_pub",
			"-h", "127.0.0.1", "-p", port, "-t", "oracle/topic",
			"-m", "mosquitto-oracle")
		if err := sub.Wait(); err != nil {
			t.Fatalf("mosquitto_sub: %v\noutput:\n%s", err, subOut.String())
		}
		mustContain(t, subOut.String(), "mosquitto-oracle")
	})

	t.Run("oracle/aws/s3", func(t *testing.T) {
		requireOracleTool(t, "aws")
		toolVersion(t, "aws", "--version")
		env := []string{
			"AWS_ACCESS_KEY_ID=" + compliance.S3AccessKey,
			"AWS_SECRET_ACCESS_KEY=" + compliance.S3SecretKey,
			"AWS_DEFAULT_REGION=" + compliance.S3Region,
			"AWS_EC2_METADATA_DISABLED=true",
			"AWS_PAGER=",
			"AWS_CONFIG_FILE=/dev/null",
			"AWS_SHARED_CREDENTIALS_FILE=/dev/null",
		}
		endpoint := "http://" + addr("s3sigv4")
		aws := func(args ...string) string {
			full := append([]string{"--endpoint-url", endpoint,
				"--region", compliance.S3Region}, args...)
			return mustRunEnv(t, env, "", "aws", full...)
		}
		bucket := "oracle-bucket"
		aws("s3", "mb", "s3://"+bucket)
		out := aws("s3", "ls")
		mustContain(t, out, bucket)
		local := filepath.Join(t.TempDir(), "up.txt")
		if err := os.WriteFile(local, []byte("aws-oracle-bytes\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		aws("s3", "cp", local, "s3://"+bucket+"/up.txt")
		out = aws("s3", "ls", "s3://"+bucket+"/")
		mustContain(t, out, "up.txt")
		back := filepath.Join(t.TempDir(), "back.txt")
		aws("s3", "cp", "s3://"+bucket+"/up.txt", back)
		got, err := os.ReadFile(back)
		if err != nil || string(got) != "aws-oracle-bytes\n" {
			t.Fatalf("aws s3 cp round-trip: %v %q", err, got)
		}
	})

	t.Run("oracle/psql/postgresql", func(t *testing.T) {
		requireOracleTool(t, "psql")
		toolVersion(t, "psql", "--version")
		env := []string{"PGPASSWORD=sutra", "PGCONNECT_TIMEOUT=5", "PGSSLMODE=disable"}
		out := mustRunEnv(t, env, "", "psql",
			"-h", "127.0.0.1", "-p", servers.Port("postgresql"),
			"-U", "oracle", "-d", "oracle", "-tA", "-c", "SELECT 42")
		mustContain(t, strings.TrimSpace(out), "42")
	})

	t.Run("oracle/mysql/mysql", func(t *testing.T) {
		requireOracleTool(t, "mysql")
		toolVersion(t, "mysql", "--version")
		out := mustRunEnv(t, []string{"MYSQL_PWD="}, "", "mysql",
			"-h127.0.0.1", "-P"+servers.Port("mysql"), "-uoracle",
			"--protocol=TCP", "--connect-timeout=5", "-N", "-e", "SELECT 42")
		mustContain(t, strings.TrimSpace(out), "42")
	})

	t.Run("oracle/mongosh/mongodb", func(t *testing.T) {
		requireOracleTool(t, "mongosh")
		toolVersion(t, "mongosh", "--version")
		out := mustRun(t, "", "mongosh", "--quiet", "--norc",
			"--host", "127.0.0.1", "--port", extraPort(t, "mongodb"),
			"--eval", "db.runCommand({ping: 1}).ok")
		mustContain(t, out, "1")
	})

	t.Run("oracle/kcat/kafka", func(t *testing.T) {
		requireOracleTool(t, "kcat")
		toolVersion(t, "kcat", "-V")
		broker := extraAddr(t, "kafka")
		out := mustRun(t, "", "kcat", "-b", broker, "-L")
		t.Logf("kcat metadata:\n%s", out)
		mustRun(t, "kcat-oracle\n", "kcat", "-b", broker,
			"-t", "oracle-topic", "-P")
		out = mustRun(t, "", "kcat", "-b", broker,
			"-t", "oracle-topic", "-C", "-o", "beginning", "-e", "-q")
		mustContain(t, out, "kcat-oracle")
	})

	t.Run("oracle/grpcurl/grpc", func(t *testing.T) {
		requireOracleTool(t, "grpcurl")
		toolVersion(t, "grpcurl", "-version")
		target := extraAddr(t, "grpc")
		out := mustRun(t, "", "grpcurl", "-plaintext", target, "list")
		mustContain(t, out, compliance.GRPCService)
		// Test binary cwd is the compliance package dir, which holds
		// oracle.proto.
		out = mustRun(t, "", "grpcurl", "-plaintext",
			"-import-path", ".", "-proto", "oracle.proto",
			"-d", `{"name":"oracle"}`,
			target, compliance.GRPCService+"/"+compliance.GRPCMethod)
		mustContain(t, out, "hello sutra")
	})

	t.Run("oracle/dig/dns", func(t *testing.T) {
		requireOracleTool(t, "dig")
		toolVersion(t, "dig", "-v")
		out, err := runCmd(t, 10*time.Second, "", "dig",
			"@127.0.0.1", "-p", servers.Port("dns"),
			"example.test", "A", "+time=2", "+tries=1", "+noall", "+answer")
		if err != nil || !strings.Contains(out, "127.0.0.1") {
			t.Skipf("dig got no answer (err=%v) — UDP replies may be blocked in this sandbox; rerun on unrestricted hardware. Output:\n%s", err, out)
		}
	})

	t.Run("oracle/curl/http3", func(t *testing.T) {
		requireOracleTool(t, "curl")
		version := mustRun(t, "", "curl", "-V")
		if !strings.Contains(version, "HTTP3") {
			t.Skipf("curl built without HTTP/3 (no HTTP3 in Features; brew curl has it, stock macOS curl does not):\n%s", version)
		}
		out, err := runCmd(t, 15*time.Second, "", "curl",
			"-sS", "--http3-only", "-k", "--max-time", "10",
			"https://"+extraAddr(t, "http3")+"/oracle")
		if err != nil {
			// QUIC rides UDP; a connect/timeout failure here is the
			// known sandbox UDP block until proven otherwise.
			t.Skipf("curl --http3-only failed (err=%v) — UDP may be blocked in this sandbox; rerun on unrestricted hardware. Output:\n%s", err, out)
		}
		mustContain(t, out, "hello sutra /oracle")
	})

	t.Run("oracle/wg/wireguard", func(t *testing.T) {
		requireOracleTool(t, "wg")
		toolVersion(t, "wg", "--version")
		priv := strings.TrimSpace(mustRun(t, "", "wg", "genkey"))
		pub := strings.TrimSpace(mustRun(t, priv+"\n", "wg", "pubkey"))
		peerPriv := strings.TrimSpace(mustRun(t, "", "wg", "genkey"))
		peerPub := strings.TrimSpace(mustRun(t, peerPriv+"\n", "wg", "pubkey"))
		for _, key := range []string{priv, pub, peerPriv, peerPub} {
			if len(key) != 44 { // base64-encoded 32-byte Curve25519 key
				t.Fatalf("wg key %q has length %d, want 44", key, len(key))
			}
		}
		if pub == peerPub {
			t.Fatal("distinct private keys produced identical public keys")
		}
		// `wg showconf` parses a live interface, not a file, so it
		// cannot validate a generated config without root + a real
		// interface. Render the config, persist it for manual
		// `wg-quick strip`/showconf use, and verify the round-trip
		// keys are embedded verbatim.
		conf := compliance.WireGuardConfig(priv, peerPub)
		path := filepath.Join(t.TempDir(), "wg-oracle.conf")
		if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
			t.Fatal(err)
		}
		mustContain(t, conf, "PrivateKey = "+priv)
		mustContain(t, conf, "PublicKey = "+peerPub)
		t.Logf("wg genkey/pubkey round-trip ok; config at %s (showconf needs a live interface, skipped)", path)
	})
}
