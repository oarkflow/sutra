package compliance_test

// UDP loopback checks with sandbox detection. Restricted sandboxes
// block unconnected UDP replies (sendto returns EPERM, or replies
// simply never arrive), which would otherwise look like a broken
// DNS/QUIC/DTLS server. Each test first probes with a self-contained
// UDP echo on 127.0.0.1 under a short deadline: if even that cannot
// round-trip, the test skips with an explicit environment reason.
// On unrestricted hardware (a Mac, normal Linux) the probe passes
// and the real assertions run — a skip there is a finding.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"
)

// udpLoopbackBlocked reports whether plain UDP echo on loopback is
// blocked in this environment, with the observed error.
func udpLoopbackBlocked() (bool, error) {
	srv, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return true, err
	}
	defer srv.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, peer, err := srv.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = srv.WriteTo(buf[:n], peer)
		}
	}()
	cli, err := net.Dial("udp", srv.LocalAddr().String())
	if err != nil {
		return true, err
	}
	defer cli.Close()
	_ = cli.SetDeadline(time.Now().Add(700 * time.Millisecond))
	if _, err := cli.Write([]byte("sutra-udp-probe")); err != nil {
		return true, err
	}
	buf := make([]byte, 512)
	n, err := cli.Read(buf)
	if err != nil {
		return true, err
	}
	if string(buf[:n]) != "sutra-udp-probe" {
		return true, errors.New("echo payload mismatch")
	}
	return false, nil
}

func requireUDPLoopback(t *testing.T) {
	t.Helper()
	if blocked, err := udpLoopbackBlocked(); blocked {
		t.Skipf("UDP loopback blocked in this sandbox (probe: %v); rerun on unrestricted hardware — a skip there is a finding", err)
	}
}

func TestUDPLoopback(t *testing.T) {
	t.Run("udp/echo", func(t *testing.T) {
		requireUDPLoopback(t)
		srv, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()
		go func() {
			buf := make([]byte, 512)
			for {
				n, peer, err := srv.ReadFrom(buf)
				if err != nil {
					return
				}
				_, _ = srv.WriteTo(buf[:n], peer)
			}
		}()
		cli, err := net.Dial("udp", srv.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()
		for _, payload := range []string{"hello-udp", "second-datagram"} {
			_ = cli.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := cli.Write([]byte(payload)); err != nil {
				t.Fatalf("write %q: %v", payload, err)
			}
			buf := make([]byte, 512)
			n, err := cli.Read(buf)
			if err != nil {
				t.Fatalf("read echo of %q: %v", payload, err)
			}
			if string(buf[:n]) != payload {
				t.Fatalf("echo = %q, want %q", buf[:n], payload)
			}
		}
	})

	t.Run("udp/dns-query", func(t *testing.T) {
		requireUDPLoopback(t)
		// Minimal DNS A query for example.test, RD set, id 0x5354.
		var q bytes.Buffer
		_ = binary.Write(&q, binary.BigEndian, uint16(0x5354)) // id
		_ = binary.Write(&q, binary.BigEndian, uint16(0x0100)) // RD
		_ = binary.Write(&q, binary.BigEndian, uint16(1))      // qdcount
		_ = binary.Write(&q, binary.BigEndian, uint16(0))      // ancount
		_ = binary.Write(&q, binary.BigEndian, uint16(0))      // nscount
		_ = binary.Write(&q, binary.BigEndian, uint16(0))      // arcount
		for _, label := range []string{"example", "test"} {
			q.WriteByte(byte(len(label)))
			q.WriteString(label)
		}
		q.WriteByte(0)
		_ = binary.Write(&q, binary.BigEndian, uint16(1)) // QTYPE A
		_ = binary.Write(&q, binary.BigEndian, uint16(1)) // QCLASS IN

		cli, err := net.Dial("udp", addr("dns"))
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()
		_ = cli.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := cli.Write(q.Bytes()); err != nil {
			t.Fatalf("write DNS query: %v", err)
		}
		buf := make([]byte, 2048)
		n, err := cli.Read(buf)
		if err != nil {
			t.Fatalf("read DNS response (UDP probe passed, so this is a real finding): %v", err)
		}
		resp := buf[:n]
		if n < 12 || binary.BigEndian.Uint16(resp[0:2]) != 0x5354 {
			t.Fatalf("DNS response id mismatch: % x", resp)
		}
		if resp[2]&0x80 == 0 {
			t.Fatalf("DNS response QR bit not set: % x", resp[:4])
		}
		if ancount := binary.BigEndian.Uint16(resp[6:8]); ancount < 1 {
			t.Fatalf("DNS ancount = %d, want >= 1: % x", ancount, resp)
		}
		// The compliance DNS handler answers 127.0.0.1 for every name.
		if !bytes.Contains(resp, []byte{127, 0, 0, 1}) {
			t.Fatalf("DNS answer does not contain 127.0.0.1: % x", resp)
		}
	})
}
