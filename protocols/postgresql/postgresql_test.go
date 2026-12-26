package postgresql

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

func readMsg(t *testing.T, c net.Conn) (byte, []byte) {
	t.Helper()
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(c, hdr); err != nil {
		t.Fatal(err)
	}
	length := binary.BigEndian.Uint32(hdr[1:5])
	body := make([]byte, length-4)
	if _, err := io.ReadFull(c, body); err != nil {
		t.Fatal(err)
	}
	return hdr[0], body
}

func TestPostgresWire(t *testing.T) {
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		if in.Operation != "query.execute" {
			t.Errorf("op %s", in.Operation)
		}
		return &kernel.Reply{Status: 200, Args: []string{"id", "name"}, Body: []byte("1\talice\n2\tbob")}, nil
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

	// SSLRequest -> 'N'
	ssl := make([]byte, 8)
	binary.BigEndian.PutUint32(ssl[0:4], 8)
	binary.BigEndian.PutUint32(ssl[4:8], sslRequest)
	c.Write(ssl)
	one := make([]byte, 1)
	io.ReadFull(c, one)
	if one[0] != 'N' {
		t.Fatalf("ssl reply %q", one)
	}

	// StartupMessage
	var body []byte
	body = binary.BigEndian.AppendUint32(body, protocolV3)
	body = append(body, []byte("user\x00sujit\x00database\x00test\x00\x00")...)
	startup := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(startup[0:4], uint32(len(startup)))
	copy(startup[4:], body)
	c.Write(startup)

	seen := map[byte]bool{}
	for {
		typ, _ := readMsg(t, c)
		seen[typ] = true
		if typ == 'Z' {
			break
		}
	}
	for _, want := range []byte{'R', 'S', 'K', 'Z'} {
		if !seen[want] {
			t.Fatalf("missing startup message %q seen %v", want, seen)
		}
	}

	// Simple Query
	q := []byte("SELECT id, name FROM users\x00")
	msg := make([]byte, 5+len(q))
	msg[0] = 'Q'
	binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(q)))
	copy(msg[5:], q)
	c.Write(msg)

	var types []byte
	var allText strings.Builder
	for {
		typ, payload := readMsg(t, c)
		types = append(types, typ)
		allText.Write(payload)
		if typ == 'Z' {
			break
		}
	}
	if string(types) != "TDDCZ" {
		t.Fatalf("query reply types %q", types)
	}
	if !strings.Contains(allText.String(), "alice") || !strings.Contains(allText.String(), "SELECT 2") {
		t.Fatalf("payload %q", allText.String())
	}

	// Terminate
	msg = make([]byte, 5)
	msg[0] = 'X'
	binary.BigEndian.PutUint32(msg[1:5], 4)
	c.Write(msg)
}
