package modbus

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

func rawExchange(t *testing.T, addr string, req []byte) []byte {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	var hdr [7]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		t.Fatal(err)
	}
	pdu := make([]byte, int(binary.BigEndian.Uint16(hdr[4:6]))-1)
	if _, err := io.ReadFull(c, pdu); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(hdr[:4], req[:4]) || hdr[6] != req[6] {
		t.Fatalf("MBAP echo mismatch: % x vs % x", hdr, req[:7])
	}
	return pdu
}

func TestModbusTCPWire(t *testing.T) {
	bank := NewBank()
	bank.SetHolding(0, 0x1234)
	bank.SetHolding(1, 0xABCD)
	bank.SetInput(5, 42)
	var ops []string
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		ops = append(ops, in.Operation)
		return kernel.OKReply(nil), nil
	})
	ln, err := ServeBank("127.0.0.1:0", h, bank)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	// Read holding 0..1: txn=1 proto=0 len=6 unit=1 fn=03 start=0 count=2
	pdu := rawExchange(t, addr, []byte{0, 1, 0, 0, 0, 6, 1, 0x03, 0, 0, 0, 2})
	if want := []byte{0x03, 0x04, 0x12, 0x34, 0xAB, 0xCD}; !bytes.Equal(pdu, want) {
		t.Fatalf("read holding = % x, want % x", pdu, want)
	}
	// Read input reg 5
	pdu = rawExchange(t, addr, []byte{0, 2, 0, 0, 0, 6, 1, 0x04, 0, 5, 0, 1})
	if want := []byte{0x04, 0x02, 0, 42}; !bytes.Equal(pdu, want) {
		t.Fatalf("read input = % x, want % x", pdu, want)
	}
	// Write single reg 10 = 0x7777 (echo), then client helper reads it back.
	pdu = rawExchange(t, addr, []byte{0, 3, 0, 0, 0, 6, 1, 0x06, 0, 10, 0x77, 0x77})
	if want := []byte{0x06, 0, 10, 0x77, 0x77}; !bytes.Equal(pdu, want) {
		t.Fatalf("write single = % x, want % x", pdu, want)
	}
	vals, err := ReadHolding(addr, 1, 10, 1)
	if err != nil || len(vals) != 1 || vals[0] != 0x7777 {
		t.Fatalf("ReadHolding = %v, %v", vals, err)
	}
	// Write multiple regs 20..21 = 1,2
	pdu = rawExchange(t, addr, []byte{0, 4, 0, 0, 0, 11, 1, 0x10, 0, 20, 0, 2, 4, 0, 1, 0, 2})
	if want := []byte{0x10, 0, 20, 0, 2}; !bytes.Equal(pdu, want) {
		t.Fatalf("write multiple = % x, want % x", pdu, want)
	}
	if bank.GetHolding(21) != 2 {
		t.Fatal("bank not updated by write multiple")
	}
	// Illegal function -> exception 0x87 0x01
	pdu = rawExchange(t, addr, []byte{0, 5, 0, 0, 0, 6, 1, 0x07, 0, 0, 0, 1})
	if want := []byte{0x87, 0x01}; !bytes.Equal(pdu, want) {
		t.Fatalf("exception = % x, want % x", pdu, want)
	}
	// Read past end -> exception 0x83 0x02
	pdu = rawExchange(t, addr, []byte{0, 6, 0, 0, 0, 6, 1, 0x03, 0xFF, 0xFF, 0, 2})
	if want := []byte{0x83, 0x02}; !bytes.Equal(pdu, want) {
		t.Fatalf("address exception = % x, want % x", pdu, want)
	}
	if len(ops) == 0 || ops[0] != "device.read" {
		t.Fatalf("handler notifications = %v", ops)
	}
}

func TestRTUCodec(t *testing.T) {
	// Known vector: 01 03 0000 000A -> CRC C5 CD (low first).
	frame := EncodeRTU(1, []byte{0x03, 0, 0, 0, 0x0A})
	if want := []byte{1, 3, 0, 0, 0, 0x0A, 0xC5, 0xCD}; !bytes.Equal(frame, want) {
		t.Fatalf("EncodeRTU = % x, want % x", frame, want)
	}
	unit, pdu, err := DecodeRTU(frame)
	if err != nil || unit != 1 || !bytes.Equal(pdu, []byte{3, 0, 0, 0, 0x0A}) {
		t.Fatalf("DecodeRTU = %d % x %v", unit, pdu, err)
	}
	frame[len(frame)-1] ^= 0xFF
	if _, _, err := DecodeRTU(frame); err == nil {
		t.Fatal("corrupt CRC accepted")
	}
	if _, _, err := DecodeRTU([]byte{1, 2}); err == nil {
		t.Fatal("short frame accepted")
	}
}
