package modbus

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func startBank(t *testing.T) (*Bank, string) {
	t.Helper()
	bank := NewBank()
	ln, err := ServeBank("127.0.0.1:0", nil, bank)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return bank, ln.Addr().String()
}

func TestCoilsDiscreteAndWrites(t *testing.T) {
	bank, addr := startBank(t)
	bank.SetCoil(0, true)
	bank.SetCoil(2, true)
	bank.SetCoil(9, true)
	bank.SetDiscrete(1, true)
	// Read coils 0..9: bits 0,2,9 -> byte0 0x05, byte1 0x02.
	pdu := rawExchange(t, addr, []byte{0, 1, 0, 0, 0, 6, 1, 0x01, 0, 0, 0, 10})
	if want := []byte{0x01, 0x02, 0x05, 0x02}; !bytes.Equal(pdu, want) {
		t.Fatalf("read coils = % x want % x", pdu, want)
	}
	pdu = rawExchange(t, addr, []byte{0, 2, 0, 0, 0, 6, 1, 0x02, 0, 0, 0, 4})
	if want := []byte{0x02, 0x01, 0x02}; !bytes.Equal(pdu, want) {
		t.Fatalf("read discrete = % x want % x", pdu, want)
	}
	// Write single coil 5 ON (FF00 echo), then bad value 0x1234 -> exc 03.
	pdu = rawExchange(t, addr, []byte{0, 3, 0, 0, 0, 6, 1, 0x05, 0, 5, 0xFF, 0x00})
	if want := []byte{0x05, 0, 5, 0xFF, 0x00}; !bytes.Equal(pdu, want) || !bank.GetCoil(5) {
		t.Fatalf("write coil = % x bank=%v", pdu, bank.GetCoil(5))
	}
	pdu = rawExchange(t, addr, []byte{0, 4, 0, 0, 0, 6, 1, 0x05, 0, 5, 0x12, 0x34})
	if want := []byte{0x85, ExcIllegalValue}; !bytes.Equal(pdu, want) {
		t.Fatalf("bad coil value = % x want % x", pdu, want)
	}
	// Write multiple coils 16..25 pattern 0xA5,0x03.
	pdu = rawExchange(t, addr, []byte{0, 5, 0, 0, 0, 9, 1, 0x0F, 0, 16, 0, 10, 2, 0xA5, 0x03})
	if want := []byte{0x0F, 0, 16, 0, 10}; !bytes.Equal(pdu, want) {
		t.Fatalf("write coils = % x want % x", pdu, want)
	}
	if !bank.GetCoil(16) || bank.GetCoil(17) || !bank.GetCoil(24) || !bank.GetCoil(25) {
		t.Fatal("coil bank not updated by 0x0F")
	}
	// Quantity limits / address overflow exceptions.
	for _, tc := range []struct {
		req  []byte
		want []byte
	}{
		{[]byte{0x01, 0, 0, 0, 0}, []byte{0x81, ExcIllegalValue}},       // count 0
		{[]byte{0x01, 0, 0, 0x07, 0xD1}, []byte{0x81, ExcIllegalValue}}, // 2001
		{[]byte{0x02, 0xFF, 0xFF, 0, 2}, []byte{0x82, ExcIllegalAddress}},
		{[]byte{0x0F, 0, 0, 0x07, 0xB1, 0}, []byte{0x8F, ExcIllegalValue}}, // 1969
		{[]byte{0x03, 0, 0, 0, 126}, []byte{0x83, ExcIllegalValue}},
		{[]byte{0x10, 0, 0, 0, 124, 0}, []byte{0x90, ExcIllegalValue}},
	} {
		req := append([]byte{0, 9, 0, 0, 0, byte(len(tc.req) + 1), 1}, tc.req...)
		if pdu := rawExchange(t, addr, req); !bytes.Equal(pdu, tc.want) {
			t.Fatalf("req % x = % x want % x", tc.req, pdu, tc.want)
		}
	}
}

func TestDiagnosticsReportIDReadWrite(t *testing.T) {
	bank, addr := startBank(t)
	bank.SetHolding(10, 111)
	// Return query data echoes.
	pdu := rawExchange(t, addr, []byte{0, 1, 0, 0, 0, 6, 1, 0x08, 0, 0, 0xAB, 0xCD})
	if want := []byte{0x08, 0, 0, 0xAB, 0xCD}; !bytes.Equal(pdu, want) {
		t.Fatalf("diag echo = % x", pdu)
	}
	// Unsupported subfunction -> illegal function.
	pdu = rawExchange(t, addr, []byte{0, 2, 0, 0, 0, 6, 1, 0x08, 0, 0x13, 0, 0})
	if want := []byte{0x88, ExcIllegalFunction}; !bytes.Equal(pdu, want) {
		t.Fatalf("diag unsupported = % x", pdu)
	}
	// Bus message count: at least the 3 diagnostics requests so far.
	pdu = rawExchange(t, addr, []byte{0, 3, 0, 0, 0, 6, 1, 0x08, 0, 0x0B, 0, 0})
	if len(pdu) != 5 || binary.BigEndian.Uint16(pdu[3:5]) < 3 {
		t.Fatalf("bus count = % x", pdu)
	}
	// Clear counters, then exception count reads back small.
	rawExchange(t, addr, []byte{0, 4, 0, 0, 0, 6, 1, 0x08, 0, 0x0A, 0, 0})
	pdu = rawExchange(t, addr, []byte{0, 5, 0, 0, 0, 6, 1, 0x08, 0, 0x0D, 0, 0})
	if got := binary.BigEndian.Uint16(pdu[3:5]); got != 0 {
		t.Fatalf("exception count after clear = %d", got)
	}
	// Report server ID.
	bank.SetServerID(0x42)
	pdu = rawExchange(t, addr, []byte{0, 6, 0, 0, 0, 2, 1, 0x11})
	if want := append([]byte{0x11, 7, 0x42, 0xFF}, []byte("Sutra")...); !bytes.Equal(pdu, want) {
		t.Fatalf("server id = % x want % x", pdu, want)
	}
	// Read/write multiple: write reg10=222, read reg10..11 -> sees 222 (write first).
	req := []byte{0, 7, 0, 0, 0, 13, 1, 0x17, 0, 10, 0, 2, 0, 10, 0, 1, 2, 0, 222}
	pdu = rawExchange(t, addr, req)
	if want := []byte{0x17, 4, 0, 222, 0, 0}; !bytes.Equal(pdu, want) {
		t.Fatalf("read/write = % x want % x", pdu, want)
	}
	// Force listen only: no response to a read; restart comms revives.
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	write := func(b []byte) {
		t.Helper()
		if _, err := c.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	write([]byte{0, 1, 0, 0, 0, 6, 1, 0x08, 0, 0x04, 0, 0}) // force listen only
	write([]byte{0, 2, 0, 0, 0, 6, 1, 0x03, 0, 0, 0, 1})    // suppressed
	write([]byte{0, 3, 0, 0, 0, 6, 1, 0x08, 0, 0x01, 0, 0}) // restart: first reply
	var hdr [7]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		t.Fatal(err)
	}
	if txn := binary.BigEndian.Uint16(hdr[0:2]); txn != 3 {
		t.Fatalf("first reply after listen-only txn = %d, want 3 (restart)", txn)
	}
	pdu = make([]byte, int(binary.BigEndian.Uint16(hdr[4:6]))-1)
	if _, err := io.ReadFull(c, pdu); err != nil {
		t.Fatal(err)
	}
	if want := []byte{0x08, 0, 1, 0, 0}; !bytes.Equal(pdu, want) {
		t.Fatalf("restart reply = % x", pdu)
	}
}

func TestClientTxnMatching(t *testing.T) {
	bank, addr := startBank(t)
	bank.SetCoil(3, true)
	cl, err := DialClient(addr, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	bits, err := cl.ReadCoils(0, 8)
	if err != nil || !bits[3] || bits[0] {
		t.Fatalf("ReadCoils = %v %v", bits, err)
	}
	if err := cl.WriteSingleCoil(4, true); err != nil || !bank.GetCoil(4) {
		t.Fatalf("WriteSingleCoil = %v bank=%v", err, bank.GetCoil(4))
	}
	// Exception surfaces as typed error.
	_, err = cl.Do([]byte{0x07, 0, 0, 0, 1})
	var exc *ExceptionError
	if !errors.As(err, &exc) || exc.Code != ExcIllegalFunction || exc.Function != 0x07 {
		t.Fatalf("exception err = %v", err)
	}
	// A server that echoes the wrong transaction id must be rejected.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 12)
		if _, err := io.ReadFull(c, buf); err != nil {
			return
		}
		resp := []byte{0x99, 0x99, 0, 0, 0, 5, 1, 0x03, 2, 0, 7} // wrong txn
		_, _ = c.Write(resp)
		time.Sleep(100 * time.Millisecond)
	}()
	if _, err := ReadHolding(ln.Addr().String(), 1, 0, 1); err == nil {
		t.Fatal("mismatched transaction id accepted")
	}
	// Pipelined requests on one connection: server echoes each txn id.
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c.Write([]byte{0x12, 0x34, 0, 0, 0, 6, 1, 0x03, 0, 0, 0, 1,
		0xAB, 0xCD, 0, 0, 0, 6, 1, 0x03, 0, 0, 0, 1})
	for _, wantTxn := range []uint16{0x1234, 0xABCD} {
		var hdr [7]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			t.Fatal(err)
		}
		if got := binary.BigEndian.Uint16(hdr[0:2]); got != wantTxn {
			t.Fatalf("echoed txn = %#x want %#x", got, wantTxn)
		}
		pdu := make([]byte, int(binary.BigEndian.Uint16(hdr[4:6]))-1)
		if _, err := io.ReadFull(c, pdu); err != nil {
			t.Fatal(err)
		}
	}
}
