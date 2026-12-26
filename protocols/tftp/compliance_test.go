package tftp

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

func dialTFTP(t *testing.T) (*net.UDPConn, net.PacketConn) {
	t.Helper()
	pc, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	ua, err := net.ResolveUDPAddr("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.DialUDP("udp", nil, ua)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	return c, pc
}

func parseOACK(t *testing.T, pkt []byte) map[string]string {
	t.Helper()
	if len(pkt) < 2 || binary.BigEndian.Uint16(pkt[:2]) != 6 {
		t.Fatalf("expected OACK, got %v", pkt)
	}
	parts := strings.Split(string(pkt[2:]), "\x00")
	opts := map[string]string{}
	for i := 0; i+1 < len(parts); i += 2 {
		if parts[i] != "" {
			opts[parts[i]] = parts[i+1]
		}
	}
	return opts
}

func TestTFTPOptionsBlksizeTsize(t *testing.T) {
	c, pc := dialTFTP(t)
	defer pc.Close()
	defer c.Close()
	buf := make([]byte, 8192)
	payload := bytes.Repeat([]byte("y"), 3000)

	// WRQ with blksize=1024, timeout=2, tsize=<len>: expect OACK echo.
	req := append([]byte{0, 2}, []byte("big.bin\x00octet\x00blksize\x001024\x00timeout\x002\x00tsize\x003000\x00")...)
	c.Write(req)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	opts := parseOACK(t, buf[:n])
	if opts["blksize"] != "1024" || opts["timeout"] != "2" || opts["tsize"] != "3000" {
		t.Fatalf("OACK opts %v", opts)
	}
	// Send in 1024-byte blocks: 1024+1024+952.
	for i, off := 1, 0; ; i++ {
		end := off + 1024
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
		if binary.BigEndian.Uint16(buf[0:2]) != 4 || binary.BigEndian.Uint16(buf[2:4]) != uint16(i) {
			t.Fatalf("ack %v want block %d", buf[:n], i)
		}
		if end-off < 1024 {
			break
		}
		off = end
	}

	// RRQ with blksize=1024, tsize=0: OACK reports actual size, then
	// ACK block 0, then DATA in 1024-byte blocks.
	req = append([]byte{0, 1}, []byte("big.bin\x00octet\x00blksize\x001024\x00tsize\x000\x00")...)
	// Retransmit-safe: previous transfer socket may still be lingering.
	var got []byte
	for attempt := 0; ; attempt++ {
		c.Write(req)
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err = c.Read(buf)
		if err == nil {
			break
		}
		if attempt >= 5 {
			t.Fatal(err)
		}
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	opts = parseOACK(t, buf[:n])
	if opts["blksize"] != "1024" || opts["tsize"] != "3000" {
		t.Fatalf("RRQ OACK opts %v", opts)
	}
	c.Write([]byte{0, 4, 0, 0}) // ACK 0
	blocks := 0
	for {
		n, err = c.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if binary.BigEndian.Uint16(buf[0:2]) != 3 {
			t.Fatalf("expected DATA got opcode %d", binary.BigEndian.Uint16(buf[0:2]))
		}
		blk := binary.BigEndian.Uint16(buf[2:4])
		blocks++
		if blocks < 3 && n-4 != 1024 {
			t.Fatalf("block %d size %d, want negotiated 1024", blk, n-4)
		}
		got = append(got, buf[4:n]...)
		ack := make([]byte, 4)
		binary.BigEndian.PutUint16(ack[0:2], 4)
		binary.BigEndian.PutUint16(ack[2:4], blk)
		c.Write(ack)
		if n-4 < 1024 {
			break
		}
	}
	if blocks != 3 || !bytes.Equal(got, payload) {
		t.Fatalf("blocks=%d payload match=%v", blocks, bytes.Equal(got, payload))
	}
}

func TestTFTPBadOption(t *testing.T) {
	c, pc := dialTFTP(t)
	defer pc.Close()
	defer c.Close()
	buf := make([]byte, 2048)
	for _, req := range []string{
		"f\x00octet\x00blksize\x004\x00",    // below minimum 8
		"f\x00octet\x00blksize\x00abc\x00",  // non-numeric
		"f\x00octet\x00timeout\x000\x00",    // below minimum 1
		"f\x00octet\x00windowsize\x004\x00", // unsupported option
		"f\x00octet\x00tsize\x00-1\x00",     // negative tsize
	} {
		// WRQ so a missing file does not mask the option error.
		c.Write(append([]byte{0, 2}, req...))
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := c.Read(buf)
		if err != nil {
			t.Fatalf("req %q: %v", req, err)
		}
		if binary.BigEndian.Uint16(buf[0:2]) != 5 || binary.BigEndian.Uint16(buf[2:4]) != 8 {
			t.Fatalf("req %q: expected ERROR 8, got %v", req, buf[:n])
		}
		// Let the transfer goroutine exit before the next request.
		time.Sleep(350 * time.Millisecond)
	}
}
