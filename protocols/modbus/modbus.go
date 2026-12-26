// Package modbus is a Modbus TCP server subset plus an RTU frame codec.
//
// Implemented: MBAP framing (server echoes transaction/protocol/unit ids;
// the client verifies them); function codes 0x01/0x02 (read coils/discrete
// inputs), 0x03/0x04 (read holding/input registers), 0x05 (write single
// coil), 0x06 (write single register), 0x08 (diagnostics subset, see
// Diag* subfunctions), 0x0F (write multiple coils), 0x10 (write multiple
// registers), 0x11 (report server ID) and 0x17 (read/write multiple
// registers); exception responses (function|0x80 + code); Modbus/TCP
// Security TLS (tls.go, port 802); an internal
// coil/register bank with diagnostic counters; CRC16-Modbus RTU
// encode/decode; a transaction-matching TCP client.
//
// Not implemented: other function codes (0x07/0x0B/0x0C/0x14/0x15/0x16/
// 0x18/0x2B...), RTU serial timing/inter-frame gaps,
// gateway routing (exception codes 0x0A/0x0B are defined but never
// generated here), broadcast (unit 0) no-response semantics, listen-only
// mode beyond the diagnostics subset in v2.go. Subset, not compliance.
package modbus

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this adapter.
const Definition = `// tier: B; oracle: modbus-spec, pymodbus
protocol modbus {
  version "tcp"
  bearer tcp
  security none
  framing mbap_header
  map read_holding -> device.read
  map read_input -> device.read
  map write_single -> device.write
  map write_multiple -> device.write
}`

// Function codes.
const (
	FuncReadCoils       = 0x01
	FuncReadDiscrete    = 0x02
	FuncReadHolding     = 0x03
	FuncReadInput       = 0x04
	FuncWriteSingleCoil = 0x05
	FuncWriteSingle     = 0x06
	FuncDiagnostics     = 0x08
	FuncWriteCoils      = 0x0F
	FuncWriteMultiple   = 0x10
	FuncReportServerID  = 0x11
	FuncReadWriteRegs   = 0x17
)

// Exception codes.
// Exception codes (Modbus Application Protocol Specification, table of
// exception codes). This server generates 0x01 (unknown function or
// diagnostics subfunction), 0x02 (address range past 65535) and 0x03
// (zero/oversize quantity, malformed PDU length, bad coil value); the
// rest are defined for client-side decoding of other devices' replies.
const (
	ExcIllegalFunction        = 0x01
	ExcIllegalAddress         = 0x02
	ExcIllegalValue           = 0x03
	ExcServerFailure          = 0x04
	ExcAcknowledge            = 0x05
	ExcServerBusy             = 0x06
	ExcMemoryParityError      = 0x08
	ExcGatewayPathUnavailable = 0x0A
	ExcGatewayTargetNoReply   = 0x0B
)

// Bank is a thread-safe register bank: 65536 holding + 65536 input registers.
type Bank struct {
	mu       sync.RWMutex
	holding  [65536]uint16
	input    [65536]uint16
	coils    [65536]bool
	discrete [65536]bool

	serverID   byte // report-server-ID byte; 0 means the default
	listenOnly bool
	diag       diagCounters
}

// NewBank returns an empty (all-zero) bank.
func NewBank() *Bank { return &Bank{} }

// SetHolding sets one holding register (setup/testing helper).
func (b *Bank) SetHolding(addr, val uint16) {
	b.mu.Lock()
	b.holding[addr] = val
	b.mu.Unlock()
}

// SetInput sets one input register (setup/testing helper).
func (b *Bank) SetInput(addr, val uint16) {
	b.mu.Lock()
	b.input[addr] = val
	b.mu.Unlock()
}

// GetHolding reads one holding register.
func (b *Bank) GetHolding(addr uint16) uint16 {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.holding[addr]
}

func (b *Bank) read(input bool, start, count uint16) []uint16 {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]uint16, count)
	src := &b.holding
	if input {
		src = &b.input
	}
	copy(out, src[start:start+count])
	return out
}

func (b *Bank) write(start uint16, vals []uint16) {
	b.mu.Lock()
	copy(b.holding[start:], vals)
	b.mu.Unlock()
}

// Serve binds addr and serves Modbus TCP in a goroutine with a fresh bank.
// The caller closes the returned listener. h may be nil; if non-nil it is
// notified (device.read / device.write) for each successful operation and
// its reply/error is otherwise ignored — the bank is authoritative.
func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeBank(addr, h, NewBank())
}

// ServeBank is Serve with a caller-supplied bank (so tests/apps can preset
// and inspect registers).
func ServeBank(addr string, h kernel.Handler, bank *Bank) (net.Listener, error) {
	if bank == nil {
		bank = NewBank()
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveConn(c, h, bank)
		}
	}()
	return ln, nil
}

func serveConn(c net.Conn, h kernel.Handler, bank *Bank) {
	serveConnAuth(c, h, bank, nil, "")
}

// serveConnAuth is serveConn with optional role authorization
// (v0.4.0, roles.go): when auth is non-nil, PDUs whose function code
// the connection's role may not use get exception 0x01 and never
// reach the bank.
func serveConnAuth(c net.Conn, h kernel.Handler, bank *Bank, auth *RoleAuthorizer, role string) {
	defer c.Close()
	for {
		// MBAP: txn(2) protocol(2) length(2) unit(1); length counts unit+PDU.
		var hdr [7]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		length := int(binary.BigEndian.Uint16(hdr[4:6]))
		if length < 2 || length > 260 { // unit + max PDU 253 + slack
			return // malformed framing: drop connection, never hang
		}
		pdu := make([]byte, length-1)
		if _, err := io.ReadFull(c, pdu); err != nil {
			return
		}
		if hdr[2] != 0 || hdr[3] != 0 {
			return // MBAP protocol identifier must be 0 (Modbus TCP)
		}
		var resp []byte
		if auth != nil && !auth.Authorize(role, pdu[0]) {
			resp = exception(pdu[0], ExcIllegalFunction)
		} else {
			resp = handlePDU(pdu, h, bank, hdr[6])
		}
		if resp == nil {
			continue // listen-only mode: no response, keep the connection
		}
		out := make([]byte, 7, 7+len(resp))
		copy(out, hdr[:7])
		binary.BigEndian.PutUint16(out[4:6], uint16(len(resp)+1))
		out = append(out, resp...)
		if _, err := c.Write(out); err != nil {
			return
		}
	}
}

func exception(fn, code byte) []byte { return []byte{fn | 0x80, code} }

func notify(h kernel.Handler, op string, unit byte, start, count uint16, vals []uint16) {
	if h == nil {
		return
	}
	body := make([]byte, 2*len(vals))
	for i, v := range vals {
		binary.BigEndian.PutUint16(body[2*i:], v)
	}
	_, _ = h.Handle(context.Background(), &kernel.Interaction{
		Protocol: "modbus", Kind: kernel.KindRequestReply, Operation: op,
		Target:   strconv.Itoa(int(start)),
		Metadata: map[string]string{"unit": strconv.Itoa(int(unit)), "count": strconv.Itoa(int(count))},
		Body:     body,
	})
}

func handlePDU(pdu []byte, h kernel.Handler, bank *Bank, unit byte) []byte {
	if len(pdu) < 1 {
		return exception(0, ExcIllegalValue)
	}
	bank.noteMessage()
	if bank.inListenOnly() && !isDiagRestart(pdu) {
		bank.noteNoResponse()
		return nil
	}
	resp := handlePDUInner(pdu, h, bank, unit)
	if len(resp) == 2 && resp[0]&0x80 != 0 {
		bank.noteException()
	}
	return resp
}

func handlePDUInner(pdu []byte, h kernel.Handler, bank *Bank, unit byte) []byte {
	fn := pdu[0]
	switch fn {
	case FuncReadCoils, FuncReadDiscrete, FuncWriteSingleCoil, FuncWriteCoils,
		FuncDiagnostics, FuncReportServerID, FuncReadWriteRegs:
		return handlePDUV2(pdu, h, bank, unit)
	case FuncReadHolding, FuncReadInput:
		if len(pdu) != 5 {
			return exception(fn, ExcIllegalValue)
		}
		start := binary.BigEndian.Uint16(pdu[1:3])
		count := binary.BigEndian.Uint16(pdu[3:5])
		if count == 0 || count > 125 {
			return exception(fn, ExcIllegalValue)
		}
		if int(start)+int(count) > 65536 {
			return exception(fn, ExcIllegalAddress)
		}
		vals := bank.read(fn == FuncReadInput, start, count)
		notify(h, "device.read", unit, start, count, vals)
		resp := make([]byte, 2, 2+2*len(vals))
		resp[0] = fn
		resp[1] = byte(2 * len(vals))
		for _, v := range vals {
			resp = binary.BigEndian.AppendUint16(resp, v)
		}
		return resp
	case FuncWriteSingle:
		if len(pdu) != 5 {
			return exception(fn, ExcIllegalValue)
		}
		addr := binary.BigEndian.Uint16(pdu[1:3])
		val := binary.BigEndian.Uint16(pdu[3:5])
		bank.write(addr, []uint16{val})
		notify(h, "device.write", unit, addr, 1, []uint16{val})
		return append([]byte(nil), pdu...) // echo
	case FuncWriteMultiple:
		if len(pdu) < 6 {
			return exception(fn, ExcIllegalValue)
		}
		start := binary.BigEndian.Uint16(pdu[1:3])
		count := binary.BigEndian.Uint16(pdu[3:5])
		byteCount := int(pdu[5])
		if count == 0 || count > 123 || byteCount != 2*int(count) || len(pdu) != 6+byteCount {
			return exception(fn, ExcIllegalValue)
		}
		if int(start)+int(count) > 65536 {
			return exception(fn, ExcIllegalAddress)
		}
		vals := make([]uint16, count)
		for i := range vals {
			vals[i] = binary.BigEndian.Uint16(pdu[6+2*i:])
		}
		bank.write(start, vals)
		notify(h, "device.write", unit, start, count, vals)
		resp := make([]byte, 5)
		resp[0] = fn
		binary.BigEndian.PutUint16(resp[1:3], start)
		binary.BigEndian.PutUint16(resp[3:5], count)
		return resp
	default:
		return exception(fn, ExcIllegalFunction)
	}
}

// CRC16 computes the Modbus CRC (poly 0xA001 reflected, init 0xFFFF).
func CRC16(data []byte) uint16 {
	crc := uint16(0xFFFF)
	for _, b := range data {
		crc ^= uint16(b)
		for i := 0; i < 8; i++ {
			if crc&1 != 0 {
				crc = crc>>1 ^ 0xA001
			} else {
				crc >>= 1
			}
		}
	}
	return crc
}

// EncodeRTU frames unit+PDU with the CRC appended low byte first.
func EncodeRTU(unit byte, pdu []byte) []byte {
	frame := make([]byte, 0, len(pdu)+3)
	frame = append(frame, unit)
	frame = append(frame, pdu...)
	crc := CRC16(frame)
	return append(frame, byte(crc), byte(crc>>8))
}

// DecodeRTU verifies the CRC and returns unit and PDU.
func DecodeRTU(frame []byte) (unit byte, pdu []byte, err error) {
	if len(frame) < 4 {
		return 0, nil, fmt.Errorf("modbus: rtu frame too short: %w", kernel.ErrMalformed)
	}
	body, got := frame[:len(frame)-2], uint16(frame[len(frame)-2])|uint16(frame[len(frame)-1])<<8
	if CRC16(body) != got {
		return 0, nil, fmt.Errorf("modbus: rtu crc mismatch: %w", kernel.ErrMalformed)
	}
	return body[0], append([]byte(nil), body[1:]...), nil
}

// ReadHolding is a minimal Modbus TCP client for function 0x03. It
// verifies the response transaction/protocol/unit ids (via Client).
func ReadHolding(addr string, unit byte, start, count uint16) ([]uint16, error) {
	cl, err := DialClient(addr, unit)
	if err != nil {
		return nil, err
	}
	defer cl.Close()
	return cl.ReadHoldingRegs(start, count)
}
