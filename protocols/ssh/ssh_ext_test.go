package ssh

// Tests for the v0.3.0 additions: certificates, extra kex/ciphers,
// compression, forwarding, agent forwarding, server-initiated rekey,
// RSA/ECDSA keys. Oracle tests use the real OpenSSH ssh client and
// ssh-keygen, skipping cleanly when absent.

import (
	"bytes"
	"compress/zlib"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// --- helpers ---------------------------------------------------------------

// keyServer starts srv with publickey auth for a fresh ed25519 key and
// returns the port and client args for key auth.
func keyServer(t *testing.T, srv *Server) (string, []string) {
	t.Helper()
	keyPath, wantKey := genKey(t)
	srv.PublicKeyAuth = func(user string, key ed25519.PublicKey) bool {
		return key.Equal(wantKey)
	}
	_, port := startServer(t, srv)
	args := append(baseSSHArgs(port),
		"-i", keyPath, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes")
	return port, args
}

func echoHandler(cmd string, ch *Channel) {
	fmt.Fprintf(ch, "cmd=%s\n", cmd)
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func echoServer(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				io.Copy(c, c)
				c.Close()
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// startSSHProcess launches ssh in the background (for -N forwarding)
// and registers cleanup.
func startSSHProcess(t *testing.T, sshBin string, env []string, args ...string) *lockedBuffer {
	t.Helper()
	cmd := exec.Command(sshBin, args...)
	if env != nil {
		cmd.Env = env
	}
	stderr := &lockedBuffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
	})
	return stderr
}

// exchangeVia dials addr (retrying until the forward is up), sends
// data, and reads the echo back.
func exchangeVia(t *testing.T, addr string, data []byte) []byte {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	var conn net.Conn
	for {
		var err error
		conn, err = net.DialTimeout("tcp", addr, 2*time.Second)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("dial %s: %v", addr, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := conn.Write(data); err != nil {
		t.Fatalf("write via %s: %v", addr, err)
	}
	got := make([]byte, len(data))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read via %s: %v", addr, err)
	}
	return got
}

func writePrivateKeyPEM(t *testing.T, priv crypto.Signer) string {
	t.Helper()
	var block *pem.Block
	switch k := priv.(type) {
	case *rsa.PrivateKey:
		block = &pem.Block{Type: "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(k)}
	case *ecdsa.PrivateKey:
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		block = &pem.Block{Type: "EC PRIVATE KEY", Bytes: der}
	case ed25519.PrivateKey:
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		block = &pem.Block{Type: "PRIVATE KEY", Bytes: der}
	default:
		t.Fatalf("unsupported key %T", priv)
	}
	path := filepath.Join(t.TempDir(), "id_key")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func authorizedLine(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	algo, blob, err := EncodePublicKeyBlob(pub)
	if err != nil {
		t.Fatal(err)
	}
	return algo + " " + base64.StdEncoding.EncodeToString(blob)
}

// --- unit: chacha20 / poly1305 ----------------------------------------------

func TestPoly1305VectorAndReference(t *testing.T) {
	// Fixed vector (value cross-checked against the big-int
	// reference below and the OpenSSH chacha oracle tests).
	key, _ := hex.DecodeString("85d6be7875556d337f4452fe42d506a8" +
		"0103808afb0db2fd4abff6af4149f51b")
	tag := poly1305Tag(key, []byte("Cryptographic Forum Research Group"))
	if got := hex.EncodeToString(tag[:]); got != "9d757c6df017514747b60cf66232d7f2" {
		t.Fatalf("poly1305 vector = %s", got)
	}
	// Cross-check against a math/big reference on random inputs.
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 130), big.NewInt(5))
	reference := func(key, msg []byte) [16]byte {
		r := new(big.Int).SetBytes(reverseBytes(key[:16]))
		clamp := new(big.Int).SetBytes(reverseBytes([]byte{
			0xff, 0xff, 0xff, 0x0f, 0xfc, 0xff, 0xff, 0x0f,
			0xfc, 0xff, 0xff, 0x0f, 0xfc, 0xff, 0xff, 0x0f}))
		r.And(r, clamp)
		s := new(big.Int).SetBytes(reverseBytes(key[16:]))
		acc := big.NewInt(0)
		for len(msg) > 0 {
			n := min(len(msg), 16)
			block := append(append([]byte(nil), msg[:n]...), 1)
			acc.Add(acc, new(big.Int).SetBytes(reverseBytes(block)))
			acc.Mul(acc, r)
			acc.Mod(acc, p)
			msg = msg[n:]
		}
		acc.Add(acc, s)
		out := reverseBytes(acc.Bytes())
		var tag [16]byte
		copy(tag[:], out)
		return tag
	}
	for i := 0; i < 200; i++ {
		k := make([]byte, 32)
		rand.Read(k)
		msg := pattern(i * 7 % 300)
		if got, want := poly1305Tag(k, msg), reference(k, msg); got != want {
			t.Fatalf("poly1305 mismatch len=%d: %x vs %x", len(msg), got, want)
		}
	}
}

func reverseBytes(b []byte) []byte {
	out := make([]byte, len(b))
	for i, v := range b {
		out[len(b)-1-i] = v
	}
	return out
}

func TestChaChaPolyPacketRoundTrip(t *testing.T) {
	key := pattern(64)
	plain := append([]byte{0, 0, 0, 20}, pattern(20)...)
	sealed := chachaPolySeal(key, 7, plain)
	if got := chachaPolyLength(key, 7, sealed[:4]); got != 20 {
		t.Fatalf("length = %d, want 20", got)
	}
	body, ok := chachaPolyOpen(key, 7, sealed[:len(plain)], sealed[len(plain):])
	if !ok || !bytes.Equal(body, plain[4:]) {
		t.Fatalf("open failed ok=%v body=%x", ok, body)
	}
	sealed[10] ^= 1
	if _, ok := chachaPolyOpen(key, 7, sealed[:len(plain)], sealed[len(plain):]); ok {
		t.Fatal("tampered packet verified")
	}
	if _, ok := chachaPolyOpen(key, 8, sealed[:len(plain)], sealed[len(plain):]); ok {
		t.Fatal("wrong-seq packet verified")
	}
}

func TestGroup14Prime(t *testing.T) {
	p := group14Prime()
	if p.BitLen() != 2048 {
		t.Fatalf("bitlen = %d", p.BitLen())
	}
	if !p.ProbablyPrime(20) {
		t.Fatal("group14 p is not prime")
	}
	q := new(big.Int).Rsh(new(big.Int).Sub(p, big.NewInt(1)), 1)
	if !q.ProbablyPrime(20) {
		t.Fatal("group14 (p-1)/2 is not prime (not a safe prime)")
	}
}

func TestKeyBlobRoundTrips(t *testing.T) {
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, priv := range []crypto.Signer{edPriv, rsaPriv, ecPriv} {
		line := authorizedLine(t, priv.Public())
		pk, err := ParseAuthorizedKey(line + " comment")
		if err != nil {
			t.Fatal(err)
		}
		if !publicKeysEqual(pk.Key, priv.Public()) {
			t.Fatalf("round trip mismatch for %s", pk.Algo)
		}
		for _, sigAlg := range sigAlgosForKey(priv.Public()) {
			blob, err := signData(priv, sigAlg, []byte("hello"))
			if err != nil {
				t.Fatal(err)
			}
			algo, sig, err := parseSignatureBlob(blob)
			if err != nil || algo != sigAlg {
				t.Fatalf("sig blob %q %v", algo, err)
			}
			if !verifySignature(priv.Public(), sigAlg, []byte("hello"), sig) {
				t.Fatalf("verify failed %s", sigAlg)
			}
			if verifySignature(priv.Public(), sigAlg, []byte("hellp"), sig) {
				t.Fatalf("verify accepted wrong data %s", sigAlg)
			}
		}
	}
}

// --- oracle: cipher/kex matrix ----------------------------------------------

func TestOracleCipherKexMatrix(t *testing.T) {
	sshBin := requireBin(t, "ssh")
	_, args := keyServer(t, &Server{ExecHandler: echoHandler})
	cases := []struct{ name, cipher, mac, kex string }{
		{"chacha-curve25519", "chacha20-poly1305@openssh.com", "", "curve25519-sha256"},
		{"gcm256-curve25519", "aes256-gcm@openssh.com", "", "curve25519-sha256"},
		{"gcm128-ecdh256", "aes128-gcm@openssh.com", "", "ecdh-sha2-nistp256"},
		{"ctr256-hmac256-ecdh256", "aes256-ctr", "hmac-sha2-256", "ecdh-sha2-nistp256"},
		{"ctr128-hmac512-ecdh384", "aes128-ctr", "hmac-sha2-512", "ecdh-sha2-nistp384"},
		{"ctr256-hmac512-group14", "aes256-ctr", "hmac-sha2-512", "diffie-hellman-group14-sha256"},
		{"chacha-group14", "chacha20-poly1305@openssh.com", "", "diffie-hellman-group14-sha256"},
		{"gcm256-ecdh521", "aes256-gcm@openssh.com", "", "ecdh-sha2-nistp521"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := append(append([]string(nil), args...),
				"-o", "Ciphers="+tc.cipher,
				"-o", "KexAlgorithms="+tc.kex)
			if tc.mac != "" {
				a = append(a, "-o", "MACs="+tc.mac)
			}
			a = append(a, "tester@127.0.0.1", "matrix")
			res := runCmd(t, 30*time.Second, nil, nil, sshBin, a...)
			if res.code != 0 || string(res.stdout) != "cmd=matrix\n" {
				t.Fatalf("code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
			}
		})
	}
}

// CTR+HMAC and chacha across a client-initiated rekey (sequence reset).
func TestOracleRekeyCTRAndChacha(t *testing.T) {
	sshBin := requireBin(t, "ssh")
	upload := pattern(128 << 10)
	download := pattern(256 << 10)
	_, args := keyServer(t, &Server{
		ExecHandler: func(cmd string, ch *Channel) {
			io.ReadAll(ch)
			ch.Write(download)
		},
	})
	for _, cipherName := range []string{"aes256-ctr", "chacha20-poly1305@openssh.com"} {
		t.Run(cipherName, func(t *testing.T) {
			a := append(append([]string(nil), args...),
				"-o", "Ciphers="+cipherName,
				"-o", "MACs=hmac-sha2-512",
				"-o", "RekeyLimit=16k",
				"tester@127.0.0.1", "cat")
			res := runCmd(t, 60*time.Second, upload, nil, sshBin, a...)
			if res.code != 0 || !bytes.Equal(res.stdout, download) {
				t.Fatalf("code=%d got %d bytes stderr=%q",
					res.code, len(res.stdout), res.stderr)
			}
		})
	}
}

// --- oracle: compression ------------------------------------------------------

func TestOracleCompression(t *testing.T) {
	sshBin := requireBin(t, "ssh")
	data := bytes.Repeat([]byte("compressible payload! "), 8192) // ~180k
	cat := func(cmd string, ch *Channel) {
		io.Copy(ch, ch)
	}
	t.Run("delayed", func(t *testing.T) {
		_, args := keyServer(t, &Server{ExecHandler: cat})
		a := append(append([]string(nil), args...), "-C",
			"tester@127.0.0.1", "cat")
		res := runCmd(t, 60*time.Second, data, nil, sshBin, a...)
		if res.code != 0 || !bytes.Equal(res.stdout, data) {
			t.Fatalf("code=%d got %d bytes stderr=%q", res.code, len(res.stdout), res.stderr)
		}
	})
	t.Run("immediate", func(t *testing.T) {
		_, args := keyServer(t, &Server{
			ExecHandler:           cat,
			CompressionAlgorithms: []string{"zlib"},
		})
		a := append(append([]string(nil), args...), "-C",
			"tester@127.0.0.1", "cat")
		res := runCmd(t, 60*time.Second, data, nil, sshBin, a...)
		if res.code != 0 || !bytes.Equal(res.stdout, data) {
			t.Fatalf("code=%d got %d bytes stderr=%q", res.code, len(res.stdout), res.stderr)
		}
	})
	t.Run("delayed-with-rekey", func(t *testing.T) {
		_, args := keyServer(t, &Server{ExecHandler: cat})
		a := append(append([]string(nil), args...), "-C",
			"-o", "RekeyLimit=16k", "tester@127.0.0.1", "cat")
		res := runCmd(t, 60*time.Second, data, nil, sshBin, a...)
		if res.code != 0 || !bytes.Equal(res.stdout, data) {
			t.Fatalf("code=%d got %d bytes stderr=%q", res.code, len(res.stdout), res.stderr)
		}
	})
}

func TestCompressorRoundTrip(t *testing.T) {
	c := newCompressor()
	d := newDecompressor()
	for i := 0; i < 50; i++ {
		payload := pattern(i * 137 % 5000)
		got, err := d.decompress(c.compress(payload))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("round trip %d mismatch", i)
		}
	}
}

// --- oracle: RSA / ECDSA host keys and user auth ------------------------------

func TestOracleRSAECDSAKeys(t *testing.T) {
	sshBin := requireBin(t, "ssh")
	rsaHost, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaUser, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ec256Host, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ec256User, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ec521Host, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	ec521User, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)

	cases := []struct {
		name      string
		host      crypto.Signer
		user      crypto.Signer
		hostAlgos string
	}{
		{"rsa", rsaHost, rsaUser, "rsa-sha2-256"},
		{"rsa-sha512", rsaHost, rsaUser, "rsa-sha2-512"},
		{"ecdsa256", ec256Host, ec256User, "ecdsa-sha2-nistp256"},
		{"ecdsa521", ec521Host, ec521User, "ecdsa-sha2-nistp521"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			userPath := writePrivateKeyPEM(t, tc.user)
			_, userBlob, _ := EncodePublicKeyBlob(tc.user.Public())
			srv := &Server{
				HostSigner: tc.host,
				PublicKeyAuthAny: func(user string, key *PublicKey) bool {
					return bytes.Equal(key.Blob, userBlob)
				},
				ExecHandler: echoHandler,
			}
			_, port := startServer(t, srv)
			kh := filepath.Join(t.TempDir(), "known_hosts")
			line := fmt.Sprintf("[127.0.0.1]:%s %s\n", port,
				authorizedLine(t, tc.host.Public()))
			if err := os.WriteFile(kh, []byte(line), 0o600); err != nil {
				t.Fatal(err)
			}
			args := []string{
				"-p", port,
				"-o", "StrictHostKeyChecking=yes",
				"-o", "UserKnownHostsFile=" + kh,
				"-o", "GlobalKnownHostsFile=/dev/null",
				"-o", "LogLevel=ERROR",
				"-o", "HostKeyAlgorithms=" + tc.hostAlgos,
				"-i", userPath, "-o", "IdentitiesOnly=yes",
				"-o", "BatchMode=yes",
				"tester@127.0.0.1", "keys",
			}
			res := runCmd(t, 30*time.Second, nil, nil, sshBin, args...)
			if res.code != 0 || string(res.stdout) != "cmd=keys\n" {
				t.Fatalf("code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
			}
		})
	}
}

// --- certificates ---------------------------------------------------------------

// genCA creates a CA keypair with ssh-keygen and returns the private
// key path and parsed CA public key.
func genCA(t *testing.T) (string, *PublicKey) {
	t.Helper()
	keygen := requireBin(t, "ssh-keygen")
	caPath := filepath.Join(t.TempDir(), "ca")
	cmd := exec.Command(keygen, "-t", "ed25519", "-N", "", "-f", caPath, "-q")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen CA: %v: %s", err, out)
	}
	pub, err := os.ReadFile(caPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ParseAuthorizedKey(strings.TrimSpace(string(pub)))
	if err != nil {
		t.Fatal(err)
	}
	return caPath, pk
}

// signCert runs ssh-keygen -s to certify pubPath (a .pub file) and
// returns the certificate file path.
func signCert(t *testing.T, caPath, pubPath string, extra ...string) string {
	t.Helper()
	keygen := requireBin(t, "ssh-keygen")
	args := append([]string{"-s", caPath, "-I", "test-id", "-z", "2"}, extra...)
	args = append(args, pubPath)
	cmd := exec.Command(keygen, args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen sign %v: %v: %s", args, err, out)
	}
	return strings.TrimSuffix(pubPath, ".pub") + "-cert.pub"
}

func certBlobFromFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ParseAuthorizedKey(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	if pk.Cert == nil {
		t.Fatalf("%s is not a certificate", path)
	}
	return pk.Blob
}

func TestOracleUserCertificate(t *testing.T) {
	sshBin := requireBin(t, "ssh")
	caPath, caPub := genCA(t)
	userPath, _ := genKey(t)
	certPath := signCert(t, caPath, userPath+".pub",
		"-n", "tester", "-V", "-5m:+52w")

	// Unit-level parse/verify of the same certificate.
	cert, err := ParseCertificate(certBlobFromFile(t, certPath))
	if err != nil {
		t.Fatal(err)
	}
	if cert.CertType != CertTypeUser || cert.KeyID != "test-id" ||
		cert.Serial != 2 || len(cert.Principals) != 1 ||
		cert.Principals[0] != "tester" {
		t.Fatalf("cert fields: %+v", cert)
	}
	if !cert.Verify(caPub.Key) {
		t.Fatal("cert Verify against CA failed")
	}
	if err := VerifyCertificate(cert, []crypto.PublicKey{caPub.Key},
		CertTypeUser, "tester", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := VerifyCertificate(cert, []crypto.PublicKey{caPub.Key},
		CertTypeUser, "mallory", time.Now()); err == nil {
		t.Fatal("wrong principal accepted")
	}
	if err := VerifyCertificate(cert, []crypto.PublicKey{caPub.Key},
		CertTypeHost, "tester", time.Now()); err == nil {
		t.Fatal("user cert accepted as host cert")
	}

	srv := &Server{
		TrustedUserCAKeys: []crypto.PublicKey{caPub.Key},
		ExecHandler:       echoHandler,
	}
	_, port := startServer(t, srv)
	args := append(baseSSHArgs(port),
		"-i", userPath, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
		"tester@127.0.0.1", "certauth")
	res := runCmd(t, 30*time.Second, nil, nil, sshBin, args...)
	if res.code != 0 || string(res.stdout) != "cmd=certauth\n" {
		t.Fatalf("cert auth: code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
	}
	// Same certificate, wrong login user: principal mismatch.
	args[len(args)-2] = "mallory@127.0.0.1"
	res = runCmd(t, 30*time.Second, nil, nil, sshBin, args...)
	if res.code == 0 {
		t.Fatalf("cert accepted for wrong principal: %q", res.stdout)
	}
}

func TestOracleUserCertificateVariants(t *testing.T) {
	sshBin := requireBin(t, "ssh")
	keygen := requireBin(t, "ssh-keygen")
	caPath, caPub := genCA(t)

	genTyped := func(typ string) string {
		path := filepath.Join(t.TempDir(), "id_"+typ)
		args := []string{"-t", typ, "-N", "", "-f", path, "-q"}
		if typ == "rsa" {
			args = append(args, "-b", "2048")
		}
		cmd := exec.Command(keygen, args...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen %s: %v: %s", typ, err, out)
		}
		return path
	}

	for _, typ := range []string{"rsa", "ecdsa"} {
		t.Run(typ+"-cert", func(t *testing.T) {
			userPath := genTyped(typ)
			signCert(t, caPath, userPath+".pub", "-n", "tester", "-V", "-5m:+52w")
			_, port := startServer(t, &Server{
				TrustedUserCAKeys: []crypto.PublicKey{caPub.Key},
				ExecHandler:       echoHandler,
			})
			args := append(baseSSHArgs(port),
				"-i", userPath, "-o", "IdentitiesOnly=yes",
				"-o", "BatchMode=yes", "tester@127.0.0.1", "typed")
			res := runCmd(t, 30*time.Second, nil, nil, sshBin, args...)
			if res.code != 0 || string(res.stdout) != "cmd=typed\n" {
				t.Fatalf("code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
			}
		})
	}

	t.Run("expired", func(t *testing.T) {
		userPath, _ := genKey(t)
		signCert(t, caPath, userPath+".pub", "-n", "tester",
			"-V", "20200101000000:20200102000000")
		_, port := startServer(t, &Server{
			TrustedUserCAKeys: []crypto.PublicKey{caPub.Key},
			ExecHandler:       echoHandler,
		})
		args := append(baseSSHArgs(port),
			"-i", userPath, "-o", "IdentitiesOnly=yes",
			"-o", "BatchMode=yes", "tester@127.0.0.1", "expired")
		res := runCmd(t, 30*time.Second, nil, nil, sshBin, args...)
		if res.code == 0 {
			t.Fatalf("expired cert accepted: %q", res.stdout)
		}
	})

	t.Run("force-command", func(t *testing.T) {
		userPath, _ := genKey(t)
		signCert(t, caPath, userPath+".pub", "-n", "tester", "-V", "-5m:+52w",
			"-O", "force-command=forced-cmd")
		_, port := startServer(t, &Server{
			TrustedUserCAKeys: []crypto.PublicKey{caPub.Key},
			ExecHandler:       echoHandler,
		})
		args := append(baseSSHArgs(port),
			"-i", userPath, "-o", "IdentitiesOnly=yes",
			"-o", "BatchMode=yes", "tester@127.0.0.1", "whatever")
		res := runCmd(t, 30*time.Second, nil, nil, sshBin, args...)
		if res.code != 0 || string(res.stdout) != "cmd=forced-cmd\n" {
			t.Fatalf("code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
		}
	})

	t.Run("untrusted-ca", func(t *testing.T) {
		userPath, _ := genKey(t)
		signCert(t, caPath, userPath+".pub", "-n", "tester", "-V", "-5m:+52w")
		_, otherCA := genCA(t)
		_, port := startServer(t, &Server{
			TrustedUserCAKeys: []crypto.PublicKey{otherCA.Key},
			ExecHandler:       echoHandler,
		})
		args := append(baseSSHArgs(port),
			"-i", userPath, "-o", "IdentitiesOnly=yes",
			"-o", "BatchMode=yes", "tester@127.0.0.1", "nope")
		res := runCmd(t, 30*time.Second, nil, nil, sshBin, args...)
		if res.code == 0 {
			t.Fatalf("untrusted CA cert accepted: %q", res.stdout)
		}
	})
}

func TestOracleHostCertificate(t *testing.T) {
	sshBin := requireBin(t, "ssh")
	caPath, caPub := genCA(t)
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostPubPath := filepath.Join(t.TempDir(), "hostkey.pub")
	if err := os.WriteFile(hostPubPath,
		[]byte(authorizedLine(t, hostPriv.Public())+" host\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	certPath := signCert(t, caPath, hostPubPath,
		"-h", "-n", "127.0.0.1", "-V", "-5m:+52w")
	certBlob := certBlobFromFile(t, certPath)
	cert, err := ParseCertificate(certBlob)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyHostCertificate(cert, []crypto.PublicKey{caPub.Key},
		"127.0.0.1", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := VerifyHostCertificate(cert, []crypto.PublicKey{caPub.Key},
		"example.com", time.Now()); err == nil {
		t.Fatal("host cert accepted for wrong hostname")
	}

	keyPath, wantKey := genKey(t)
	_, port := startServer(t, &Server{
		HostSigner:   hostPriv,
		HostCertBlob: certBlob,
		PublicKeyAuth: func(user string, key ed25519.PublicKey) bool {
			return key.Equal(wantKey)
		},
		ExecHandler: echoHandler,
	})
	kh := filepath.Join(t.TempDir(), "known_hosts")
	line := "@cert-authority * " + authorizedLine(t, caPub.Key) + "\n"
	if err := os.WriteFile(kh, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{
		"-p", port,
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + kh,
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "LogLevel=ERROR",
		"-o", "HostKeyAlgorithms=ssh-ed25519-cert-v01@openssh.com",
		"-i", keyPath, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
		"tester@127.0.0.1", "hostcert",
	}
	res := runCmd(t, 30*time.Second, nil, nil, sshBin, args...)
	if res.code != 0 || string(res.stdout) != "cmd=hostcert\n" {
		t.Fatalf("code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
	}
}

// --- oracle: forwarding ---------------------------------------------------------

func TestOracleForwardLocal(t *testing.T) {
	sshBin := requireBin(t, "ssh")
	echoPort := echoServer(t)
	_, args := keyServer(t, &Server{
		AllowDirectTCPIP: true,
		ExecHandler:      echoHandler,
	})
	local := freePort(t)
	a := append(append([]string(nil), args...), "-N",
		"-L", fmt.Sprintf("127.0.0.1:%d:127.0.0.1:%d", local, echoPort),
		"tester@127.0.0.1")
	stderr := startSSHProcess(t, sshBin, nil, a...)
	data := pattern(64 << 10)
	got := exchangeVia(t, fmt.Sprintf("127.0.0.1:%d", local), data)
	if !bytes.Equal(got, data) {
		t.Fatalf("-L echo mismatch (%d bytes), ssh stderr: %s", len(got), stderr)
	}
}

func TestOracleForwardLocalDenied(t *testing.T) {
	sshBin := requireBin(t, "ssh")
	echoPort := echoServer(t)
	_, args := keyServer(t, &Server{ExecHandler: echoHandler}) // forwarding off
	local := freePort(t)
	a := append(append([]string(nil), args...), "-N",
		"-L", fmt.Sprintf("127.0.0.1:%d:127.0.0.1:%d", local, echoPort),
		"tester@127.0.0.1")
	startSSHProcess(t, sshBin, nil, a...)
	// The local listener comes up, but the channel open is refused, so
	// no echo comes back.
	deadline := time.Now().Add(15 * time.Second)
	var conn net.Conn
	for {
		var err error
		conn, err = net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", local), time.Second)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("local forward listener never came up")
		}
		time.Sleep(100 * time.Millisecond)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	conn.Write([]byte("hello"))
	buf := make([]byte, 5)
	if _, err := io.ReadFull(conn, buf); err == nil {
		t.Fatalf("denied forwarding echoed %q", buf)
	}
}

func TestOracleForwardDynamicSOCKS(t *testing.T) {
	sshBin := requireBin(t, "ssh")
	echoPort := echoServer(t)
	_, args := keyServer(t, &Server{
		AllowDirectTCPIP: true,
		ExecHandler:      echoHandler,
	})
	local := freePort(t)
	a := append(append([]string(nil), args...), "-N",
		"-D", fmt.Sprintf("127.0.0.1:%d", local),
		"tester@127.0.0.1")
	startSSHProcess(t, sshBin, nil, a...)
	addr := fmt.Sprintf("127.0.0.1:%d", local)
	deadline := time.Now().Add(15 * time.Second)
	var conn net.Conn
	for {
		var err error
		conn, err = net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("socks listener never came up")
		}
		time.Sleep(100 * time.Millisecond)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	// SOCKS5 greeting + CONNECT to the echo server.
	conn.Write([]byte{5, 1, 0})
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil || reply[1] != 0 {
		t.Fatalf("socks greeting reply %v err %v", reply, err)
	}
	req := []byte{5, 1, 0, 1, 127, 0, 0, 1, byte(echoPort >> 8), byte(echoPort)}
	conn.Write(req)
	head := make([]byte, 10)
	if _, err := io.ReadFull(conn, head); err != nil || head[1] != 0 {
		t.Fatalf("socks connect reply %v err %v", head, err)
	}
	data := pattern(8192)
	conn.Write(data)
	got := make([]byte, len(data))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("socks echo mismatch err=%v", err)
	}
}

func TestOracleForwardRemote(t *testing.T) {
	sshBin := requireBin(t, "ssh")
	echoPort := echoServer(t)
	_, args := keyServer(t, &Server{
		AllowRemoteForwarding: true,
		ExecHandler:           echoHandler,
	})
	remote := freePort(t)
	a := append(append([]string(nil), args...), "-N",
		"-o", "ExitOnForwardFailure=yes",
		"-R", fmt.Sprintf("127.0.0.1:%d:127.0.0.1:%d", remote, echoPort),
		"tester@127.0.0.1")
	stderr := startSSHProcess(t, sshBin, nil, a...)
	data := pattern(64 << 10)
	got := exchangeVia(t, fmt.Sprintf("127.0.0.1:%d", remote), data)
	if !bytes.Equal(got, data) {
		t.Fatalf("-R echo mismatch (%d bytes), ssh stderr: %s", len(got), stderr)
	}
}

// --- oracle: agent forwarding ---------------------------------------------------

func TestOracleAgentForwarding(t *testing.T) {
	sshBin := requireBin(t, "ssh")
	// Fake agent: answers SSH_AGENTC_REQUEST_IDENTITIES (11) with one
	// identity (the test key).
	_, wantKey := genKey(t)
	_, blob, _ := EncodePublicKeyBlob(wantKey)
	sockPath := filepath.Join(t.TempDir(), "agent.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				for {
					var hdr [4]byte
					if _, err := io.ReadFull(c, hdr[:]); err != nil {
						return
					}
					payload := make([]byte, binary.BigEndian.Uint32(hdr[:]))
					if _, err := io.ReadFull(c, payload); err != nil {
						return
					}
					var resp bytes.Buffer
					resp.WriteByte(12) // SSH_AGENT_IDENTITIES_ANSWER
					putUint32(&resp, 1)
					putString(&resp, blob)
					putString(&resp, []byte("fake-agent-key"))
					var out bytes.Buffer
					putUint32(&out, uint32(resp.Len()))
					out.Write(resp.Bytes())
					c.Write(out.Bytes())
				}
			}(c)
		}
	}()

	keyPath, authKey := genKey(t)
	_ = authKey
	srv := &Server{
		AllowAgentForwarding: true,
		PublicKeyAuth: func(user string, key ed25519.PublicKey) bool {
			return true
		},
		ExecHandler: func(cmd string, ch *Channel) {
			agent, err := ch.DialAgent()
			if err != nil {
				fmt.Fprintf(ch, "dial-agent-error: %v\n", err)
				return
			}
			defer agent.Close()
			// SSH_AGENTC_REQUEST_IDENTITIES
			agent.Write([]byte{0, 0, 0, 1, 11})
			var hdr [4]byte
			if _, err := io.ReadFull(agent, hdr[:]); err != nil {
				fmt.Fprintf(ch, "agent-read-error: %v\n", err)
				return
			}
			payload := make([]byte, binary.BigEndian.Uint32(hdr[:]))
			if _, err := io.ReadFull(agent, payload); err != nil {
				fmt.Fprintf(ch, "agent-read-error: %v\n", err)
				return
			}
			p := &parser{buf: payload}
			typ := p.byte()
			n := p.uint32()
			keyBlob := p.str()
			comment := string(p.str())
			fmt.Fprintf(ch, "agent type=%d keys=%d comment=%s blobmatch=%v\n",
				typ, n, comment, bytes.Equal(keyBlob, blob))
		},
	}
	_, port := startServer(t, srv)
	args := append(baseSSHArgs(port),
		"-A", "-o", "ForwardAgent=yes",
		"-i", keyPath, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
		"tester@127.0.0.1", "agent")
	env := append(os.Environ(), "SSH_AUTH_SOCK="+sockPath)
	res := runCmd(t, 30*time.Second, nil, env, sshBin, args...)
	want := "agent type=12 keys=1 comment=fake-agent-key blobmatch=true\n"
	if res.code != 0 || string(res.stdout) != want {
		t.Fatalf("code=%d stdout=%q want %q stderr=%q",
			res.code, res.stdout, want, res.stderr)
	}
}

// --- oracle: server-initiated rekey ----------------------------------------------

func TestOracleServerRekeyBytes(t *testing.T) {
	sshBin := requireBin(t, "ssh")
	upload := pattern(128 << 10)
	download := pattern(256 << 10)
	srv := &Server{
		RekeyAfterBytes: 16 << 10,
		ExecHandler: func(cmd string, ch *Channel) {
			io.ReadAll(ch)
			ch.Write(download)
		},
	}
	_, args := keyServer(t, srv)
	a := append(append([]string(nil), args...), "tester@127.0.0.1", "cat")
	res := runCmd(t, 60*time.Second, upload, nil, sshBin, a...)
	if res.code != 0 || !bytes.Equal(res.stdout, download) {
		t.Fatalf("code=%d got %d bytes stderr=%q", res.code, len(res.stdout), res.stderr)
	}
	if srv.kexCount.Load() == 0 {
		t.Fatal("server never rekeyed despite RekeyAfterBytes")
	}
	t.Logf("server rekeys: %d", srv.kexCount.Load())
}

func TestOracleServerRekeyTime(t *testing.T) {
	sshBin := requireBin(t, "ssh")
	srv := &Server{
		RekeyAfter: 300 * time.Millisecond,
		ExecHandler: func(cmd string, ch *Channel) {
			time.Sleep(800 * time.Millisecond)
			fmt.Fprint(ch, "after-rekey\n")
		},
	}
	_, args := keyServer(t, srv)
	a := append(append([]string(nil), args...), "tester@127.0.0.1", "slow")
	res := runCmd(t, 60*time.Second, nil, nil, sshBin, a...)
	if res.code != 0 || string(res.stdout) != "after-rekey\n" {
		t.Fatalf("code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
	}
	if srv.kexCount.Load() == 0 {
		t.Fatal("server never rekeyed despite RekeyAfter")
	}
}

func TestOracleRSAHostCertificate(t *testing.T) {
	sshBin := requireBin(t, "ssh")
	caPath, caPub := genCA(t)
	hostPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	hostPubPath := filepath.Join(t.TempDir(), "hostkey.pub")
	if err := os.WriteFile(hostPubPath,
		[]byte(authorizedLine(t, hostPriv.Public())+" host\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	certPath := signCert(t, caPath, hostPubPath,
		"-h", "-n", "127.0.0.1", "-V", "-5m:+52w")
	keyPath, wantKey := genKey(t)
	_, port := startServer(t, &Server{
		HostSigner:   hostPriv,
		HostCertBlob: certBlobFromFile(t, certPath),
		PublicKeyAuth: func(user string, key ed25519.PublicKey) bool {
			return key.Equal(wantKey)
		},
		ExecHandler: echoHandler,
	})
	kh := filepath.Join(t.TempDir(), "known_hosts")
	line := "@cert-authority * " + authorizedLine(t, caPub.Key) + "\n"
	if err := os.WriteFile(kh, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, algo := range []string{
		"rsa-sha2-256-cert-v01@openssh.com",
		"ssh-rsa-cert-v01@openssh.com",
	} {
		args := []string{
			"-p", port,
			"-o", "StrictHostKeyChecking=yes",
			"-o", "UserKnownHostsFile=" + kh,
			"-o", "GlobalKnownHostsFile=/dev/null",
			"-o", "LogLevel=ERROR",
			"-o", "HostKeyAlgorithms=" + algo,
			"-i", keyPath, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
			"tester@127.0.0.1", "rsahostcert",
		}
		res := runCmd(t, 30*time.Second, nil, nil, sshBin, args...)
		if res.code != 0 || string(res.stdout) != "cmd=rsahostcert\n" {
			t.Fatalf("%s: code=%d stdout=%q stderr=%q",
				algo, res.code, res.stdout, res.stderr)
		}
	}
}

// Inflater stress: many packets, mixed compressible/incompressible
// data crossing the 32 KiB dictionary, at several zlib levels
// (including stored blocks and Huffman-only).
func TestInflaterStress(t *testing.T) {
	random := make([]byte, 70000)
	rand.Read(random)
	packets := [][]byte{
		[]byte("hello hello hello"),
		pattern(40000),
		random[:30000],
		bytes.Repeat([]byte("abc"), 20000),
		random[30000:],
		{},
		[]byte("tail"),
	}
	for _, level := range []int{0, 1, 6, 9, -2} { // -2 = HuffmanOnly
		var buf bytes.Buffer
		w, err := zlib.NewWriterLevel(&buf, level)
		if err != nil {
			t.Fatal(err)
		}
		d := newDecompressor()
		for i, payload := range packets {
			buf.Reset()
			w.Write(payload)
			w.Flush()
			got, err := d.decompress(buf.Bytes())
			if err != nil {
				t.Fatalf("level %d packet %d: %v", level, i, err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("level %d packet %d: got %d bytes want %d",
					level, i, len(got), len(payload))
			}
		}
		w.Close()
	}
}

func TestOracleServerRekeyWithCompression(t *testing.T) {
	sshBin := requireBin(t, "ssh")
	data := bytes.Repeat([]byte("rekey and compress! "), 8192)
	srv := &Server{
		RekeyAfterBytes: 16 << 10,
		ExecHandler:     func(cmd string, ch *Channel) { io.Copy(ch, ch) },
	}
	_, args := keyServer(t, srv)
	a := append(append([]string(nil), args...), "-C", "tester@127.0.0.1", "cat")
	res := runCmd(t, 60*time.Second, data, nil, sshBin, a...)
	if res.code != 0 || !bytes.Equal(res.stdout, data) {
		t.Fatalf("code=%d got %d bytes stderr=%q", res.code, len(res.stdout), res.stderr)
	}
	if srv.kexCount.Load() == 0 {
		t.Fatal("server never rekeyed")
	}
}

func TestServerValidation(t *testing.T) {
	if _, err := Serve("127.0.0.1:0", &Server{
		CompressionAlgorithms: []string{"lzma"},
	}); err == nil {
		t.Fatal("bad compression algorithm accepted")
	}
	if _, err := Serve("127.0.0.1:0", &Server{
		HostCertBlob: []byte{1, 2, 3},
	}); err == nil {
		t.Fatal("bad host certificate accepted")
	}
	// Host certificate for a different key than the signer.
	caPath, _ := genCA(t)
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	pubPath := filepath.Join(t.TempDir(), "hostkey.pub")
	os.WriteFile(pubPath, []byte(authorizedLine(t, hostPriv.Public())+" h\n"), 0o644)
	certPath := signCert(t, caPath, pubPath, "-h", "-n", "127.0.0.1", "-V", "-5m:+52w")
	if _, err := Serve("127.0.0.1:0", &Server{
		HostSigner:   otherPriv,
		HostCertBlob: certBlobFromFile(t, certPath),
	}); err == nil {
		t.Fatal("mismatched host certificate accepted")
	}
	if _, err := ParseCertificate([]byte{0, 0, 0, 3, 'x'}); err == nil {
		t.Fatal("garbage certificate parsed")
	}
	if _, err := ParsePublicKeyBlob([]byte{0, 0, 0, 7, 's', 's', 'h', '-', 'x', 'x', 'x'}); err == nil {
		t.Fatal("garbage public key parsed")
	}
}

func TestCertCriticalOptionsUnit(t *testing.T) {
	addr := &net.TCPAddr{IP: net.ParseIP("192.0.2.7"), Port: 1234}
	cert := &Certificate{
		CertType:        CertTypeUser,
		CriticalOptions: map[string][]byte{},
	}
	if _, err := cert.checkUserCert(addr); err != nil {
		t.Fatal(err)
	}
	// Unknown critical option: reject.
	cert.CriticalOptions["bogus-option"] = nil
	if _, err := cert.checkUserCert(addr); err == nil {
		t.Fatal("unknown critical option accepted")
	}
	delete(cert.CriticalOptions, "bogus-option")
	// source-address mismatch / match.
	var v bytes.Buffer
	putString(&v, []byte("198.51.100.0/24"))
	cert.CriticalOptions["source-address"] = v.Bytes()
	if _, err := cert.checkUserCert(addr); err == nil {
		t.Fatal("source-address mismatch accepted")
	}
	v.Reset()
	putString(&v, []byte("192.0.2.0/24,2001:db8::/32"))
	cert.CriticalOptions["source-address"] = v.Bytes()
	if _, err := cert.checkUserCert(addr); err != nil {
		t.Fatal(err)
	}
}
