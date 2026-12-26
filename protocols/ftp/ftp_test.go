package ftp

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestFTP(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(c)
	readReply := func() string {
		t.Helper()
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimRight(line, "\r\n")
	}
	if !strings.HasPrefix(readReply(), "220") {
		t.Fatal("greeting")
	}
	cmd := func(s string) string {
		t.Helper()
		io.WriteString(c, s+"\r\n")
		return readReply()
	}
	if !strings.HasPrefix(cmd("USER anonymous"), "331") {
		t.Fatal("user")
	}
	if !strings.HasPrefix(cmd("PASS x@y"), "230") {
		t.Fatal("pass")
	}
	pasv := func() net.Conn {
		t.Helper()
		resp := cmd("PASV")
		start := strings.Index(resp, "(")
		end := strings.Index(resp, ")")
		parts := strings.Split(resp[start+1:end], ",")
		p1, _ := strconv.Atoi(parts[4])
		p2, _ := strconv.Atoi(parts[5])
		dc, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", p1*256+p2))
		if err != nil {
			t.Fatal(err)
		}
		dc.SetDeadline(time.Now().Add(5 * time.Second))
		return dc
	}
	// STOR
	dc := pasv()
	io.WriteString(c, "STOR hello.txt\r\n")
	if !strings.HasPrefix(readReply(), "150") {
		t.Fatal("stor 150")
	}
	io.WriteString(dc, "hello ftp")
	dc.Close()
	if !strings.HasPrefix(readReply(), "226") {
		t.Fatal("stor 226")
	}
	// LIST
	dc = pasv()
	io.WriteString(c, "LIST\r\n")
	readReply()
	listing, _ := io.ReadAll(dc)
	dc.Close()
	readReply()
	if !strings.Contains(string(listing), "hello.txt") {
		t.Fatalf("list %q", listing)
	}
	// RETR
	dc = pasv()
	io.WriteString(c, "RETR hello.txt\r\n")
	readReply()
	data, _ := io.ReadAll(dc)
	dc.Close()
	readReply()
	if string(data) != "hello ftp" {
		t.Fatalf("retr %q", data)
	}
	if !strings.HasPrefix(cmd("QUIT"), "221") {
		t.Fatal("quit")
	}
}
