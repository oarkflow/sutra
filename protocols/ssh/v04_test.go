package ssh

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSignCertificateRoundTripAndOracle(t *testing.T) {
	_, ca, _ := ed25519.GenerateKey(rand.Reader)
	subject, _, _ := ed25519.GenerateKey(rand.Reader)
	blob, err := SignCertificate(ca, subject, CertOptions{
		Serial: 42, KeyID: "test-id", Principals: []string{"sujit"},
		Extensions: map[string][]byte{"permit-pty": nil},
	})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ParseCertificate(blob)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Serial != 42 || cert.KeyID != "test-id" || !cert.HasPrincipal("sujit") {
		t.Fatalf("cert fields: %+v", cert)
	}
	if !cert.Verify(ca.Public()) {
		t.Fatal("cert signature does not verify")
	}
	line, err := CertificateLine(blob, "comment")
	if err != nil {
		t.Fatal(err)
	}
	// Oracle: ssh-keygen -L -f cert.pub
	keygen := requireBin(t, "ssh-keygen")
	path := filepath.Join(t.TempDir(), "id-cert.pub")
	if err := os.WriteFile(path, []byte(line+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res := runCmd(t, 10*time.Second, nil, nil, keygen, "-L", "-f", path)
	if res.code != 0 || !strings.Contains(string(res.stdout), "test-id") ||
		!strings.Contains(string(res.stdout), "sujit") {
		t.Fatalf("ssh-keygen -L: code=%d out=%s err=%s", res.code, res.stdout, res.stderr)
	}
	// RSA CA + host cert.
	rsaCA, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	hostBlob, err := SignCertificate(rsaCA, subject, CertOptions{
		CertType: CertTypeHost, Principals: []string{"example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	hc, err := ParseCertificate(hostBlob)
	if err != nil || hc.CertType != CertTypeHost || !hc.Verify(rsaCA.Public()) {
		t.Fatalf("host cert: %v %+v", err, hc)
	}
}

func TestCTModexp(t *testing.T) {
	prime := group14Prime()
	for _, tc := range []struct{ base, exp int64 }{{2, 12345}, {1234567, 987654321}} {
		got := ctModexp(big.NewInt(tc.base), big.NewInt(tc.exp), prime, 320)
		want := new(big.Int).Exp(big.NewInt(tc.base), big.NewInt(tc.exp), prime)
		if got.Cmp(want) != 0 {
			t.Fatalf("ctModexp(%d,%d) mismatch", tc.base, tc.exp)
		}
	}
	// Small modulus.
	if got := ctModexp(big.NewInt(5), big.NewInt(117), big.NewInt(19), 16); got.Cmp(big.NewInt(1)) != 0 {
		t.Fatalf("small ctModexp = %v", got)
	}
}

func TestOracleEtM(t *testing.T) {
	sshBin := requireBin(t, "ssh")
	_, args := keyServer(t, &Server{ExecHandler: echoHandler})
	for _, mac := range []string{"hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com"} {
		a := append(append([]string(nil), args...),
			"-o", "Ciphers=aes256-ctr", "-o", "MACs="+mac,
			"sujit@127.0.0.1", "hello")
		res := runCmd(t, 20*time.Second, nil, nil, sshBin, a...)
		if res.code != 0 || string(res.stdout) != "cmd=hello\n" {
			t.Fatalf("mac %s: code=%d out=%s err=%s", mac, res.code, res.stdout, res.stderr)
		}
	}
}

func TestOracleX11Request(t *testing.T) {
	sshBin := requireBin(t, "ssh")
	keyPath, pub := genKey(t)
	got := make(chan X11Request, 1)
	_, port := startServer(t, &Server{
		PublicKeyAuth:      func(user string, k ed25519.PublicKey) bool { return k.Equal(pub) },
		AllowX11Forwarding: true,
		X11Handler:         func(req X11Request, ch *Channel) { got <- req },
		ExecHandler:        func(cmd string, ch *Channel) { ch.Write([]byte("x11-ok\n")) },
	})
	args := append(baseSSHArgs(port), "-i", keyPath, "-o", "IdentitiesOnly=yes",
		"-X", "-o", "ForwardX11Trusted=yes", "sujit@127.0.0.1", "true")
	// DISPLAY must be set for ssh to request x11; use a fake display and
	// xauth may be absent, in which case ssh warns but still runs.
	env := append(os.Environ(), "DISPLAY=:99")
	res := runCmd(t, 20*time.Second, nil, env, sshBin, args...)
	if !strings.Contains(string(res.stdout), "x11-ok") {
		t.Fatalf("x11 exec: code=%d out=%s err=%s", res.code, res.stdout, res.stderr)
	}
	select {
	case req := <-got:
		if req.AuthProtocol == "" {
			t.Fatalf("empty x11 auth protocol: %+v", req)
		}
	case <-time.After(2 * time.Second):
		t.Skip("ssh client did not send x11-req (no xauth/display in sandbox)")
	}
}
