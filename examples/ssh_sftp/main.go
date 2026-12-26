// SSH + SFTP server, exercised by the real OpenSSH sftp client.
package main

import (
	"crypto/ed25519"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/oarkflow/sutra/protocols/sftp"
	"github.com/oarkflow/sutra/protocols/ssh"
)

func main() {
	if _, err := exec.LookPath("sftp"); err != nil {
		fmt.Println("sftp client not found, skipping oracle part")
		fmt.Println("OK ssh_sftp")
		return
	}
	dir, err := os.MkdirTemp("", "sutra-ssh-example")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(dir)
	key := filepath.Join(dir, "id_ed25519")
	if out, err := exec.Command("ssh-keygen", "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
		log.Fatalf("ssh-keygen: %v %s", err, out)
	}
	files := sftp.NewServer(nil, sftp.Options{})
	srv := &ssh.Server{
		PublicKeyAuth: func(user string, k ed25519.PublicKey) bool { return true },
		SubsystemHandler: func(name string, ch *ssh.Channel) {
			if name == "sftp" {
				files.ServeConn(ch)
			}
		},
	}
	ln, err := ssh.Serve("127.0.0.1:0", srv)
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	local := filepath.Join(dir, "hello.txt")
	os.WriteFile(local, []byte("namaste over sftp\n"), 0o644)
	batch := fmt.Sprintf("put %s /hello.txt\nget /hello.txt %s\n", local, filepath.Join(dir, "back.txt"))
	cmd := exec.Command("sftp", "-P", port, "-i", key,
		"-oStrictHostKeyChecking=no", "-oUserKnownHostsFile=/dev/null",
		"-oBatchMode=yes", "-b", "-", "sujit@127.0.0.1")
	cmd.Stdin = strings.NewReader(batch)
	out, err := cmd.CombinedOutput()
	if err != nil {
		log.Fatalf("sftp: %v\n%s", err, out)
	}
	back, err := os.ReadFile(filepath.Join(dir, "back.txt"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("round-trip via OpenSSH sftp: %s", back)
	fmt.Println("OK ssh_sftp")
}
