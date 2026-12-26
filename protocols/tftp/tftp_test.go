package tftp

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestTFTPWriteRead(t *testing.T) {
	pc, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	server := pc.LocalAddr()

	ua, err := net.ResolveUDPAddr("udp", server.String())
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.DialUDP("udp", nil, ua)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))

	payload := bytes.Repeat([]byte("x"), 1200) // 3 blocks: 512+512+176

	// WRQ
	req := append([]byte{0, 2}, []byte("file.bin\x00octet\x00")...)
	c.Write(req)
	buf := make([]byte, 2048)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint16(buf[:2]) != 4 || binary.BigEndian.Uint16(buf[2:4]) != 0 {
		t.Fatalf("expected ACK0, got %v", buf[:n])
	}
	for i, off := 1, 0; ; i++ {
		end := off + 512
		if end > len(payload) {
			end = len(payload)
		}
		pkt := make([]byte, 4+end-off)
		binary.BigEndian.PutUint16(pkt[0:2], 3)
		binary.BigEndian.PutUint16(pkt[2:4], uint16(i))
		copy(pkt[4:], payload[off:end])
		c.Write(pkt)
		n, err = c.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if binary.BigEndian.Uint16(buf[2:4]) != uint16(i) {
			t.Fatalf("ack block %d want %d", binary.BigEndian.Uint16(buf[2:4]), i)
		}
		if end-off < 512 {
			break
		}
		off = end
	}

	// RRQ
	req = append([]byte{0, 1}, []byte("file.bin\x00octet\x00")...)
	c.Write(req)
	var got []byte
	for {
		n, err := c.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if binary.BigEndian.Uint16(buf[:2]) != 3 {
			t.Fatalf("expected DATA, got opcode %d", binary.BigEndian.Uint16(buf[:2]))
		}
		blk := binary.BigEndian.Uint16(buf[2:4])
		got = append(got, buf[4:n]...)
		ack := make([]byte, 4)
		binary.BigEndian.PutUint16(ack[0:2], 4)
		binary.BigEndian.PutUint16(ack[2:4], blk)
		c.Write(ack)
		if n-4 < 512 {
			break
		}
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch %d vs %d", len(got), len(payload))
	}

	// Missing file -> ERROR 1. Retransmit like a real TFTP client: a
	// request sent immediately after the previous transfer can land on
	// the closing transfer socket.
	req = append([]byte{0, 1}, []byte("nope\x00octet\x00")...)
	for attempt := 0; ; attempt++ {
		c.Write(req)
		c.SetReadDeadline(time.Now().Add(1 * time.Second))
		n, err = c.Read(buf)
		if err == nil {
			break
		}
		if attempt >= 5 {
			t.Fatal(err)
		}
	}
	if binary.BigEndian.Uint16(buf[:2]) != 5 || binary.BigEndian.Uint16(buf[2:4]) != 1 {
		t.Fatalf("expected ERROR1 got %v", buf[:n])
	}
}
