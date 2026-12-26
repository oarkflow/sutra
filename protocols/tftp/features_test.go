package tftp

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestNetasciiTranslationUnit(t *testing.T) {
	cases := []struct{ stored, wire string }{
		{"a\nb\n", "a\r\nb\r\n"},
		{"a\rb", "a\r\x00b"},
		{"a\r\nb", "a\r\nb"}, // existing CRLF unchanged on encode
		{"no newline", "no newline"},
		{"trailing\r", "trailing\r\x00"},
		{"\n", "\r\n"},
	}
	for _, tc := range cases {
		if got := string(toNetascii([]byte(tc.stored))); got != tc.wire {
			t.Errorf("toNetascii(%q) = %q, want %q", tc.stored, got, tc.wire)
		}
	}
	// Decode: CRLF->LF, CR NUL->CR, lone CR/LF kept.
	if got := string(fromNetascii([]byte("a\r\nb\r\x00c\rd\ne"))); got != "a\nb\rc\rd\ne" {
		t.Errorf("fromNetascii = %q", got)
	}
	// Round trip.
	orig := []byte("line1\nline2\rline3\n")
	if got := fromNetascii(toNetascii(orig)); !bytes.Equal(got, orig) {
		t.Errorf("round trip %q != %q", got, orig)
	}
}

// Raw-wire netascii WRQ then RRQ over a connected socket: wire bytes use
// CRLF / CR NUL, stored form uses LF / CR.
func TestTFTPNetasciiWire(t *testing.T) {
	pc, err := ServeWithOptions("127.0.0.1:0", nil, Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	ua, _ := net.ResolveUDPAddr("udp", pc.LocalAddr().String())
	c, err := net.DialUDP("udp", nil, ua)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 2048)

	// WRQ netascii with wire payload "a\r\nb\r\x00c" (one short block).
	c.Write(append([]byte{0, 2}, []byte("notes.txt\x00netascii\x00")...))
	n, err := c.Read(buf)
	if err != nil || binary.BigEndian.Uint16(buf[:2]) != opACK {
		t.Fatalf("wrq ack %v %v", buf[:n], err)
	}
	wire := []byte("a\r\nb\r\x00c")
	pkt := append([]byte{0, 3, 0, 1}, wire...)
	c.Write(pkt)
	n, err = c.Read(buf)
	if err != nil || binary.BigEndian.Uint16(buf[2:4]) != 1 {
		t.Fatalf("data ack %v %v", buf[:n], err)
	}

	// RRQ netascii: DATA must carry the CRLF/CR-NUL wire form again.
	c.Write(append([]byte{0, 1}, []byte("notes.txt\x00netascii\x00")...))
	n, err = c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint16(buf[:2]) != opDATA || !bytes.Equal(buf[4:n], wire) {
		t.Fatalf("rrq netascii data %q want %q", buf[4:n], wire)
	}
	c.Write([]byte{0, 4, 0, 1})

	// RRQ octet: stored form is LF / bare CR (translation really happened).
	time.Sleep(400 * time.Millisecond) // let transfer socket linger expire
	c.Write(append([]byte{0, 1}, []byte("notes.txt\x00octet\x00")...))
	n, err = c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(buf[4:n]); got != "a\nb\rc" {
		t.Fatalf("stored form %q want %q", got, "a\nb\rc")
	}
	c.Write([]byte{0, 4, 0, 1})
}

// SeparateTID: first reply must come from a different (ephemeral) port,
// and the transfer continues with that port.
func TestTFTPSeparateTID(t *testing.T) {
	pc, err := ServeWithOptions("127.0.0.1:0", nil, Options{SeparateTID: true, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	serverAddr := pc.LocalAddr().(*net.UDPAddr)

	// Seed a file via WRQ from an unconnected socket, following the TID.
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 2048)

	// This sandbox permits only connected UDP client sockets, so an
	// unconnected WriteTo may be refused outright; skip the wire half
	// then (it runs on a normal host). Plumbing is unit-tested below.
	if _, err := c.WriteTo(append([]byte{0, 2}, []byte("tid.txt\x00octet\x00")...), serverAddr); err != nil {
		t.Skipf("sandbox blocks unconnected UDP: %v", err)
	}
	n, from, err := c.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	tid := from.(*net.UDPAddr)
	if tid.Port == serverAddr.Port {
		t.Fatalf("SeparateTID reply came from server port %d", tid.Port)
	}
	if binary.BigEndian.Uint16(buf[:2]) != opACK || binary.BigEndian.Uint16(buf[2:4]) != 0 {
		t.Fatalf("expected ACK0 from TID, got %v", buf[:n])
	}
	// DATA goes to the TID, ACK comes back from the TID. Some sandboxes
	// block UDP to any port other than the one first contacted; then
	// the wire half cannot run here (plumbing is unit-tested below).
	if _, err := c.WriteTo(append([]byte{0, 3, 0, 1}, []byte("hello tid")...), tid); err != nil {
		t.Skipf("sandbox blocks UDP to TID port: %v", err)
	}
	n, from, err = c.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if from.(*net.UDPAddr).Port != tid.Port || binary.BigEndian.Uint16(buf[2:4]) != 1 {
		t.Fatalf("ack from %v block %v", from, buf[:n])
	}

	// RRQ: DATA arrives from a fresh TID port; ACK to it.
	time.Sleep(400 * time.Millisecond)
	c.WriteTo(append([]byte{0, 1}, []byte("tid.txt\x00octet\x00")...), serverAddr)
	n, from, err = c.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if from.(*net.UDPAddr).Port == serverAddr.Port {
		t.Fatal("RRQ DATA came from server port with SeparateTID")
	}
	if binary.BigEndian.Uint16(buf[:2]) != opDATA || string(buf[4:n]) != "hello tid" {
		t.Fatalf("rrq data %q", buf[:n])
	}
	c.WriteTo([]byte{0, 4, 0, 1}, from)
}

// Option plumbing: dialTransfer picks the server port by default and an
// ephemeral TID port with SeparateTID (no packets sent).
func TestTFTPSeparateTIDPlumbing(t *testing.T) {
	pc, err := ServeWithOptions("127.0.0.1:0", nil, Options{SeparateTID: true})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	client, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	srv := &server{opts: Options{SeparateTID: true}, data: map[string][]byte{}}
	conn, err := srv.dialTransfer(pc.LocalAddr(), client.LocalAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if conn.LocalAddr().(*net.UDPAddr).Port == pc.LocalAddr().(*net.UDPAddr).Port {
		t.Fatal("SeparateTID dialTransfer used the server port")
	}
	srv2 := &server{opts: Options{}, data: map[string][]byte{}}
	conn2, err := srv2.dialTransfer(pc.LocalAddr(), client.LocalAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	if conn2.LocalAddr().(*net.UDPAddr).Port != pc.LocalAddr().(*net.UDPAddr).Port {
		t.Fatalf("default dialTransfer port %v, want server port %v",
			conn2.LocalAddr(), pc.LocalAddr())
	}
}
