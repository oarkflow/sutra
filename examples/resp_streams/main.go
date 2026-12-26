// RESP (Redis) streams with a consumer group, spoken as raw RESP over
// one TCP connection: XGROUP CREATE, XADD, XREADGROUP, XPENDING, XACK.
package main

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/oarkflow/sutra/protocols/resp"
)

// client is a minimal raw RESP client: commands are encoded as RESP
// arrays by hand and replies decoded generically (string / int64 /
// []any / nil).
type client struct {
	c net.Conn
	r *bufio.Reader
}

func (cl *client) do(args ...string) any {
	var sb strings.Builder
	fmt.Fprintf(&sb, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&sb, "$%d\r\n%s\r\n", len(a), a)
	}
	if _, err := io.WriteString(cl.c, sb.String()); err != nil {
		log.Fatalf("%s: write: %v", args[0], err)
	}
	v, err := readReply(cl.r)
	if err != nil {
		log.Fatalf("%s: %v", args[0], err)
	}
	return v
}

func readReply(r *bufio.Reader) (any, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if line == "" {
		return nil, fmt.Errorf("empty reply")
	}
	switch line[0] {
	case '+':
		return line[1:], nil
	case '-':
		return nil, fmt.Errorf("server error: %s", line[1:])
	case ':':
		return strconv.ParseInt(line[1:], 10, 64)
	case '$':
		n, err := strconv.Atoi(line[1:])
		if err != nil || n < -1 {
			return nil, fmt.Errorf("bad bulk length %q", line)
		}
		if n == -1 {
			return nil, nil
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return string(buf[:n]), nil
	case '*', '%':
		n, err := strconv.Atoi(line[1:])
		if err != nil || n < -1 {
			return nil, fmt.Errorf("bad array length %q", line)
		}
		if n == -1 {
			return nil, nil
		}
		if line[0] == '%' {
			n *= 2
		}
		out := make([]any, 0, n)
		for i := 0; i < n; i++ {
			v, err := readReply(r)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case '_':
		return nil, nil
	default:
		return nil, fmt.Errorf("unknown reply type %q", line[0])
	}
}

func main() {
	ln, err := resp.Serve("127.0.0.1:0", nil)
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	cl := &client{c: conn, r: bufio.NewReader(conn)}

	// Create the stream + consumer group in one step (MKSTREAM).
	fmt.Printf("XGROUP CREATE orders workers 0 MKSTREAM -> %v\n",
		cl.do("XGROUP", "CREATE", "orders", "workers", "0", "MKSTREAM"))

	// Produce two entries; * asks the server to assign IDs.
	id1 := cl.do("XADD", "orders", "*", "item", "momo", "qty", "2").(string)
	id2 := cl.do("XADD", "orders", "*", "item", "chowmein", "qty", "1").(string)
	fmt.Printf("XADD -> %s, %s (XLEN %v)\n", id1, id2, cl.do("XLEN", "orders"))

	// Consumer alice reads new entries (>) for the group; they land in
	// her pending-entries list until acked.
	v := cl.do("XREADGROUP", "GROUP", "workers", "alice", "COUNT", "10",
		"STREAMS", "orders", ">").([]any)
	entries := v[0].([]any)[1].([]any)
	if len(entries) != 2 {
		log.Fatalf("XREADGROUP returned %d entries, want 2", len(entries))
	}
	var ids []string
	for _, e := range entries {
		entry := e.([]any)
		ids = append(ids, entry[0].(string))
		fmt.Printf("alice received %s %v\n", entry[0], entry[1])
	}
	if ids[0] != id1 || ids[1] != id2 {
		log.Fatalf("delivered ids %v, want [%s %s]", ids, id1, id2)
	}

	// Both entries are pending for alice.
	pending := cl.do("XPENDING", "orders", "workers").([]any)
	fmt.Printf("XPENDING -> count=%v range=%v..%v consumers=%v\n",
		pending[0], pending[1], pending[2], pending[3])
	if pending[0] != int64(2) {
		log.Fatalf("pending count = %v, want 2", pending[0])
	}

	// Ack both; the pending list drains.
	acked := cl.do("XACK", "orders", "workers", ids[0], ids[1])
	fmt.Printf("XACK %s %s -> %v\n", ids[0], ids[1], acked)
	if acked != int64(2) {
		log.Fatalf("XACK = %v, want 2", acked)
	}
	pending = cl.do("XPENDING", "orders", "workers").([]any)
	fmt.Printf("XPENDING after ack -> count=%v\n", pending[0])
	if pending[0] != int64(0) {
		log.Fatalf("pending after ack = %v, want 0", pending[0])
	}

	// Nothing new for the group right now.
	if v := cl.do("XREADGROUP", "GROUP", "workers", "alice", "STREAMS", "orders", ">"); v != nil {
		log.Fatalf("second XREADGROUP = %v, want nil", v)
	}
	fmt.Println("XREADGROUP with nothing new -> nil")
	fmt.Println("OK resp_streams")
}
