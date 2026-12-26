package mysql

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

func TestMySQLWire(t *testing.T) {
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return &kernel.Reply{Status: 200, Args: []string{"id", "name"}, Body: []byte("1\talice")}, nil
	})
	ln, err := Serve("127.0.0.1:0", h)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))

	// Handshake seq 0, protocol 10, server version string.
	seq, hs, err := readPacket(c)
	if err != nil {
		t.Fatal(err)
	}
	if seq != 0 || hs[0] != 10 || !bytes.Contains(hs, []byte("8.0.0-sutra")) {
		t.Fatalf("handshake seq=%d payload=%q", seq, hs)
	}
	// Login response seq 1: caps, max packet, charset, reserved, user, auth.
	var login []byte
	login = binary.LittleEndian.AppendUint32(login, serverCaps)
	login = binary.LittleEndian.AppendUint32(login, 1<<24)
	login = append(login, 33)
	login = append(login, make([]byte, 23)...)
	login = append(login, "sujit"...)
	login = append(login, 0)
	login = append(login, 0) // auth-response length 0
	login = append(login, "mysql_native_password"...)
	login = append(login, 0)
	if err := writePacket(c, 1, login); err != nil {
		t.Fatal(err)
	}
	seq, ok, err := readPacket(c)
	if err != nil {
		t.Fatal(err)
	}
	if seq != 2 || len(ok) == 0 || ok[0] != 0x00 {
		t.Fatalf("login OK seq=%d payload=%v", seq, ok)
	}

	// COM_PING
	writePacket(c, 0, []byte{comPing})
	seq, ok, err = readPacket(c)
	if err != nil || seq != 1 || ok[0] != 0x00 {
		t.Fatalf("ping seq=%d %v %v", seq, ok, err)
	}

	// COM_QUERY resultset: colcount, 2 coldefs, EOF, row, EOF.
	writePacket(c, 0, append([]byte{comQuery}, "SELECT id, name FROM users"...))
	var packets [][]byte
	for {
		_, p, err := readPacket(c)
		if err != nil {
			t.Fatal(err)
		}
		packets = append(packets, p)
		// Final EOF is 0xfe with 5 bytes after row packets.
		if len(packets) >= 6 {
			break
		}
	}
	if packets[0][0] != 2 {
		t.Fatalf("column count %v", packets[0])
	}
	if !bytes.Contains(packets[1], []byte("id")) || !bytes.Contains(packets[2], []byte("name")) {
		t.Fatalf("column defs %q %q", packets[1], packets[2])
	}
	if packets[3][0] != 0xfe {
		t.Fatalf("expected EOF after coldefs %v", packets[3])
	}
	if !strings.Contains(string(packets[4]), "alice") {
		t.Fatalf("row %q", packets[4])
	}
	if packets[5][0] != 0xfe {
		t.Fatalf("expected final EOF %v", packets[5])
	}

	// COM_QUIT
	writePacket(c, 0, []byte{comQuit})
}
