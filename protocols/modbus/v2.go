package modbus

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// Diagnostics subfunctions (function 0x08) implemented here. Others
// (0x0005-0x0009, 0x0013, 0x0015+) return ExcIllegalFunction.
const (
	DiagReturnQueryData     = 0x0000 // echo the data field
	DiagRestartComms        = 0x0001 // clear counters + listen-only; data 0xFF00 also "clears log" (no log here)
	DiagReturnDiagRegister  = 0x0002 // always 0x0000 in this subset
	DiagChangeASCIIDelim    = 0x0003 // accepted, stored nowhere (no ASCII mode); echoes request
	DiagForceListenOnly     = 0x0004 // no response; only DiagRestartComms is honoured afterwards
	DiagClearCounters       = 0x000A
	DiagBusMessageCount     = 0x000B
	DiagBusCommErrorCount   = 0x000C // always 0: no serial bus here
	DiagBusExceptionCount   = 0x000D
	DiagServerMessageCount  = 0x000E
	DiagServerNoResponseCnt = 0x000F
	DiagServerNAKCount      = 0x0010 // always 0: NAK exception never generated
	DiagServerBusyCount     = 0x0011 // always 0: busy exception never generated
	DiagBusCharOverrunCount = 0x0012 // always 0: no serial bus here
	DiagClearOverrun        = 0x0014
)

// diagCounters are the function-0x08 counters. Counts wrap at 65535
// (the wire field is one register), per spec.
type diagCounters struct {
	busMessages    uint16 // PDUs seen (all units/connections on this bank)
	busExceptions  uint16 // exception responses sent
	serverMessages uint16 // PDUs addressed to this server (same as bus here)
	noResponse     uint16 // listen-only suppressions
}

func (b *Bank) noteMessage() {
	b.mu.Lock()
	b.diag.busMessages++
	b.diag.serverMessages++
	b.mu.Unlock()
}
func (b *Bank) noteException() {
	b.mu.Lock()
	b.diag.busExceptions++
	b.mu.Unlock()
}
func (b *Bank) noteNoResponse() {
	b.mu.Lock()
	b.diag.noResponse++
	b.mu.Unlock()
}
func (b *Bank) inListenOnly() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.listenOnly
}

func isDiagRestart(pdu []byte) bool {
	return len(pdu) >= 3 && pdu[0] == FuncDiagnostics &&
		binary.BigEndian.Uint16(pdu[1:3]) == DiagRestartComms
}

// SetCoil / GetCoil / SetDiscrete / GetDiscrete access the bit banks.
func (b *Bank) SetCoil(addr uint16, on bool) {
	b.mu.Lock()
	b.coils[addr] = on
	b.mu.Unlock()
}
func (b *Bank) GetCoil(addr uint16) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.coils[addr]
}
func (b *Bank) SetDiscrete(addr uint16, on bool) {
	b.mu.Lock()
	b.discrete[addr] = on
	b.mu.Unlock()
}
func (b *Bank) GetDiscrete(addr uint16) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.discrete[addr]
}

// SetServerID sets the byte reported by function 0x11 (default 0x53 'S').
func (b *Bank) SetServerID(id byte) {
	b.mu.Lock()
	b.serverID = id
	b.mu.Unlock()
}

func (b *Bank) readBits(discrete bool, start, count uint16) []bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]bool, count)
	src := &b.coils
	if discrete {
		src = &b.discrete
	}
	copy(out, src[start:start+count])
	return out
}

func packBits(bits []bool) []byte {
	out := make([]byte, (len(bits)+7)/8)
	for i, on := range bits { // LSB of first byte = lowest address
		if on {
			out[i/8] |= 1 << (i % 8)
		}
	}
	return out
}

func handlePDUV2(pdu []byte, h kernel.Handler, bank *Bank, unit byte) []byte {
	fn := pdu[0]
	switch fn {
	case FuncReadCoils, FuncReadDiscrete:
		if len(pdu) != 5 {
			return exception(fn, ExcIllegalValue)
		}
		start := binary.BigEndian.Uint16(pdu[1:3])
		count := binary.BigEndian.Uint16(pdu[3:5])
		if count == 0 || count > 2000 {
			return exception(fn, ExcIllegalValue)
		}
		if int(start)+int(count) > 65536 {
			return exception(fn, ExcIllegalAddress)
		}
		packed := packBits(bank.readBits(fn == FuncReadDiscrete, start, count))
		notify(h, "device.read", unit, start, count, nil)
		return append([]byte{fn, byte(len(packed))}, packed...)
	case FuncWriteSingleCoil:
		if len(pdu) != 5 {
			return exception(fn, ExcIllegalValue)
		}
		addr := binary.BigEndian.Uint16(pdu[1:3])
		val := binary.BigEndian.Uint16(pdu[3:5])
		if val != 0xFF00 && val != 0x0000 { // only these two are legal
			return exception(fn, ExcIllegalValue)
		}
		bank.SetCoil(addr, val == 0xFF00)
		notify(h, "device.write", unit, addr, 1, nil)
		return append([]byte(nil), pdu...) // echo
	case FuncWriteCoils:
		if len(pdu) < 6 {
			return exception(fn, ExcIllegalValue)
		}
		start := binary.BigEndian.Uint16(pdu[1:3])
		count := binary.BigEndian.Uint16(pdu[3:5])
		byteCount := int(pdu[5])
		if count == 0 || count > 1968 || byteCount != (int(count)+7)/8 || len(pdu) != 6+byteCount {
			return exception(fn, ExcIllegalValue)
		}
		if int(start)+int(count) > 65536 {
			return exception(fn, ExcIllegalAddress)
		}
		bank.mu.Lock()
		for i := 0; i < int(count); i++ {
			bank.coils[int(start)+i] = pdu[6+i/8]&(1<<(i%8)) != 0
		}
		bank.mu.Unlock()
		notify(h, "device.write", unit, start, count, nil)
		resp := make([]byte, 5)
		resp[0] = fn
		binary.BigEndian.PutUint16(resp[1:3], start)
		binary.BigEndian.PutUint16(resp[3:5], count)
		return resp
	case FuncDiagnostics:
		return handleDiagnostics(pdu, bank)
	case FuncReportServerID:
		if len(pdu) != 1 {
			return exception(fn, ExcIllegalValue)
		}
		bank.mu.RLock()
		id := bank.serverID
		bank.mu.RUnlock()
		if id == 0 {
			id = 0x53
		}
		// byte count, server id, run indicator 0xFF (on), vendor data.
		data := append([]byte{id, 0xFF}, []byte("Sutra")...)
		return append([]byte{fn, byte(len(data))}, data...)
	case FuncReadWriteRegs:
		// readStart(2) readQty(2) writeStart(2) writeQty(2) byteCount(1) values
		if len(pdu) < 10 {
			return exception(fn, ExcIllegalValue)
		}
		rStart := binary.BigEndian.Uint16(pdu[1:3])
		rCount := binary.BigEndian.Uint16(pdu[3:5])
		wStart := binary.BigEndian.Uint16(pdu[5:7])
		wCount := binary.BigEndian.Uint16(pdu[7:9])
		byteCount := int(pdu[9])
		if rCount == 0 || rCount > 125 || wCount == 0 || wCount > 121 ||
			byteCount != 2*int(wCount) || len(pdu) != 10+byteCount {
			return exception(fn, ExcIllegalValue)
		}
		if int(rStart)+int(rCount) > 65536 || int(wStart)+int(wCount) > 65536 {
			return exception(fn, ExcIllegalAddress)
		}
		vals := make([]uint16, wCount)
		for i := range vals {
			vals[i] = binary.BigEndian.Uint16(pdu[10+2*i:])
		}
		bank.write(wStart, vals) // write happens before the read (spec)
		read := bank.read(false, rStart, rCount)
		notify(h, "device.write", unit, wStart, wCount, vals)
		notify(h, "device.read", unit, rStart, rCount, read)
		resp := []byte{fn, byte(2 * len(read))}
		for _, v := range read {
			resp = binary.BigEndian.AppendUint16(resp, v)
		}
		return resp
	}
	return exception(fn, ExcIllegalFunction)
}

func handleDiagnostics(pdu []byte, bank *Bank) []byte {
	fn := pdu[0]
	if len(pdu) != 5 {
		return exception(fn, ExcIllegalValue)
	}
	sub := binary.BigEndian.Uint16(pdu[1:3])
	data := binary.BigEndian.Uint16(pdu[3:5])
	echo := func(v uint16) []byte {
		resp := make([]byte, 5)
		resp[0] = fn
		binary.BigEndian.PutUint16(resp[1:3], sub)
		binary.BigEndian.PutUint16(resp[3:5], v)
		return resp
	}
	switch sub {
	case DiagReturnQueryData, DiagChangeASCIIDelim:
		return echo(data)
	case DiagRestartComms:
		if data != 0x0000 && data != 0xFF00 {
			return exception(fn, ExcIllegalValue)
		}
		bank.mu.Lock()
		bank.diag = diagCounters{}
		bank.listenOnly = false
		bank.mu.Unlock()
		return echo(data)
	case DiagReturnDiagRegister, DiagBusCommErrorCount, DiagServerNAKCount,
		DiagServerBusyCount, DiagBusCharOverrunCount:
		return echo(0)
	case DiagForceListenOnly:
		bank.mu.Lock()
		bank.listenOnly = true
		bank.mu.Unlock()
		return nil // spec: no response
	case DiagClearCounters, DiagClearOverrun:
		bank.mu.Lock()
		bank.diag = diagCounters{}
		bank.mu.Unlock()
		return echo(0)
	case DiagBusMessageCount:
		bank.mu.RLock()
		defer bank.mu.RUnlock()
		return echo(bank.diag.busMessages)
	case DiagBusExceptionCount:
		bank.mu.RLock()
		defer bank.mu.RUnlock()
		return echo(bank.diag.busExceptions)
	case DiagServerMessageCount:
		bank.mu.RLock()
		defer bank.mu.RUnlock()
		return echo(bank.diag.serverMessages)
	case DiagServerNoResponseCnt:
		bank.mu.RLock()
		defer bank.mu.RUnlock()
		return echo(bank.diag.noResponse)
	default:
		return exception(fn, ExcIllegalFunction)
	}
}

// ExceptionError is a Modbus exception response seen by the client.
type ExceptionError struct {
	Function byte // function code without the 0x80 bit
	Code     byte // Exc* code
}

func (e *ExceptionError) Error() string {
	return fmt.Sprintf("modbus: exception function 0x%02x code 0x%02x", e.Function, e.Code)
}

// Client is a Modbus TCP client that allocates transaction ids and
// verifies the response's transaction id, protocol id and unit id match
// the request (a mismatch is an error, never silently accepted).
// One Client is safe for concurrent use; requests are serialised.
type Client struct {
	conn net.Conn
	unit byte
	txn  atomic.Uint32
	mu   sync.Mutex
}

// DialClient connects to a Modbus TCP server for the given unit id.
func DialClient(addr string, unit byte) (*Client, error) {
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	return &Client{conn: c, unit: unit}, nil
}

// Close closes the connection.
func (cl *Client) Close() error { return cl.conn.Close() }

// Do sends one PDU and returns the response PDU. Exception responses
// return *ExceptionError. The transaction id starts at 1 and increments
// per request (wrapping at 65535 -> 0 -> 1...).
func (cl *Client) Do(pdu []byte) ([]byte, error) {
	if len(pdu) < 1 || len(pdu) > 253 {
		return nil, fmt.Errorf("modbus: bad PDU length %d: %w", len(pdu), kernel.ErrMalformed)
	}
	cl.mu.Lock()
	defer cl.mu.Unlock()
	txn := uint16(cl.txn.Add(1))
	_ = cl.conn.SetDeadline(time.Now().Add(5 * time.Second))
	req := make([]byte, 7, 7+len(pdu))
	binary.BigEndian.PutUint16(req[0:2], txn)
	// protocol id 0
	binary.BigEndian.PutUint16(req[4:6], uint16(len(pdu)+1))
	req[6] = cl.unit
	req = append(req, pdu...)
	if _, err := cl.conn.Write(req); err != nil {
		return nil, err
	}
	var hdr [7]byte
	if _, err := io.ReadFull(cl.conn, hdr[:]); err != nil {
		return nil, err
	}
	if got := binary.BigEndian.Uint16(hdr[0:2]); got != txn {
		return nil, fmt.Errorf("modbus: transaction id mismatch: sent %d got %d: %w", txn, got, kernel.ErrMalformed)
	}
	if hdr[2] != 0 || hdr[3] != 0 {
		return nil, fmt.Errorf("modbus: nonzero protocol id in response: %w", kernel.ErrMalformed)
	}
	if hdr[6] != cl.unit {
		return nil, fmt.Errorf("modbus: unit id mismatch: sent %d got %d: %w", cl.unit, hdr[6], kernel.ErrMalformed)
	}
	length := int(binary.BigEndian.Uint16(hdr[4:6]))
	if length < 2 || length > 260 {
		return nil, fmt.Errorf("modbus: bad response length %d: %w", length, kernel.ErrMalformed)
	}
	resp := make([]byte, length-1)
	if _, err := io.ReadFull(cl.conn, resp); err != nil {
		return nil, err
	}
	if len(resp) == 2 && resp[0] == pdu[0]|0x80 {
		return nil, &ExceptionError{Function: pdu[0], Code: resp[1]}
	}
	if resp[0] != pdu[0] {
		return nil, fmt.Errorf("modbus: function mismatch: sent 0x%02x got 0x%02x: %w", pdu[0], resp[0], kernel.ErrMalformed)
	}
	return resp, nil
}

func (cl *Client) readBits(fn byte, start, count uint16) ([]bool, error) {
	pdu := []byte{fn, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(pdu[1:3], start)
	binary.BigEndian.PutUint16(pdu[3:5], count)
	resp, err := cl.Do(pdu)
	if err != nil {
		return nil, err
	}
	if len(resp) < 2 || int(resp[1]) != len(resp)-2 || int(resp[1]) != (int(count)+7)/8 {
		return nil, fmt.Errorf("modbus: malformed bit-read response: %w", kernel.ErrMalformed)
	}
	out := make([]bool, count)
	for i := range out {
		out[i] = resp[2+i/8]&(1<<(i%8)) != 0
	}
	return out, nil
}

// ReadCoils reads count coils (function 0x01) starting at start.
func (cl *Client) ReadCoils(start, count uint16) ([]bool, error) {
	return cl.readBits(FuncReadCoils, start, count)
}

// ReadDiscrete reads count discrete inputs (function 0x02).
func (cl *Client) ReadDiscrete(start, count uint16) ([]bool, error) {
	return cl.readBits(FuncReadDiscrete, start, count)
}

// WriteSingleCoil writes one coil (function 0x05).
func (cl *Client) WriteSingleCoil(addr uint16, on bool) error {
	pdu := []byte{FuncWriteSingleCoil, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(pdu[1:3], addr)
	if on {
		binary.BigEndian.PutUint16(pdu[3:5], 0xFF00)
	}
	_, err := cl.Do(pdu)
	return err
}

// ReadHoldingRegs reads holding registers (function 0x03) on this client.
func (cl *Client) ReadHoldingRegs(start, count uint16) ([]uint16, error) {
	pdu := []byte{FuncReadHolding, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(pdu[1:3], start)
	binary.BigEndian.PutUint16(pdu[3:5], count)
	resp, err := cl.Do(pdu)
	if err != nil {
		return nil, err
	}
	if len(resp) < 2 || int(resp[1]) != len(resp)-2 || len(resp)%2 != 0 {
		return nil, fmt.Errorf("modbus: malformed read response: %w", kernel.ErrMalformed)
	}
	vals := make([]uint16, (len(resp)-2)/2)
	for i := range vals {
		vals[i] = binary.BigEndian.Uint16(resp[2+2*i:])
	}
	if uint16(len(vals)) != count {
		return nil, fmt.Errorf("modbus: expected %d registers, got %d", count, len(vals))
	}
	return vals, nil
}
