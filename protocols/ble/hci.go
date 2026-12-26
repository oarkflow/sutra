package ble

// HCI packet layer subset (Bluetooth Core Spec Vol 4 Part E,
// H4 UART transport): packet-type framing for command / ACL /
// event packets, encode/decode for the LE advertising, scanning,
// connection and encryption commands and the command-complete /
// command-status / disconnection-complete / LE meta events a host
// stack needs to bring up a link, and a loopback controller stub
// that answers those commands in-memory.
//
// Honest limits: no SCO/ISO data handling beyond framing, no
// vendor commands, the loopback controller is a stub (it does not
// model radio timing, advertising reports from peers, or ACL
// flow control beyond echoing ACL data on known handles).

import (
	"encoding/binary"
	"fmt"
	"io"
	"sync"

	"github.com/oarkflow/sutra/kernel"
)

// H4 packet types.
const (
	HCIPacketCommand = 0x01
	HCIPacketACL     = 0x02
	HCIPacketSCO     = 0x03
	HCIPacketEvent   = 0x04
	HCIPacketISO     = 0x05
)

// HCI opcodes (OGF<<10 | OCF) in this subset.
const (
	HCIReset                        = 0x0C03
	HCIReadBDAddr                   = 0x1009
	HCIDisconnect                   = 0x0406
	HCISetEventMask                 = 0x0C01
	HCILESetEventMask               = 0x2001
	HCILEReadBufferSize             = 0x2002
	HCILESetRandomAddress           = 0x2005
	HCILESetAdvertisingParameters   = 0x2006
	HCILESetAdvertisingData         = 0x2008
	HCILESetScanResponseData        = 0x2009
	HCILESetAdvertiseEnable         = 0x200A
	HCILESetScanParameters          = 0x200B
	HCILESetScanEnable              = 0x200C
	HCILECreateConnection           = 0x200D
	HCILECreateConnectionCancel     = 0x200E
	HCILEConnectionUpdate           = 0x2013
	HCILEStartEncryption            = 0x2019
	HCILELongTermKeyRequestReply    = 0x201A
	HCILELongTermKeyRequestNegReply = 0x201B
)

// HCI event codes in this subset.
const (
	HCIEventDisconnectionComplete = 0x05
	HCIEventEncryptionChange      = 0x08
	HCIEventCommandComplete       = 0x0E
	HCIEventCommandStatus         = 0x0F
	HCIEventLEMeta                = 0x3E
)

// LE meta subevent codes.
const (
	HCILESubConnectionComplete = 0x01
	HCILESubAdvertisingReport  = 0x02
	HCILESubConnectionUpdate   = 0x03
	HCILESubLongTermKeyRequest = 0x05
)

// HCI status codes used here.
const (
	HCIStatusSuccess              = 0x00
	HCIStatusUnknownCommand       = 0x01
	HCIStatusUnknownConnection    = 0x02
	HCIStatusInvalidParameters    = 0x12
	HCIStatusRemoteUserTerminated = 0x13
)

// HCIPacket is one H4 packet: type byte plus payload (without the
// type byte).
type HCIPacket struct {
	Type    byte
	Payload []byte
}

// EncodeHCIPacket frames a packet with its H4 type byte.
func EncodeHCIPacket(p HCIPacket) ([]byte, error) {
	if p.Type < HCIPacketCommand || p.Type > HCIPacketISO {
		return nil, fmt.Errorf("%w: HCI packet type %#02x", kernel.ErrMalformed, p.Type)
	}
	return append([]byte{p.Type}, p.Payload...), nil
}

// DecodeHCIPacket splits an H4 frame into type and payload,
// validating the payload length fields for command/ACL/event.
func DecodeHCIPacket(b []byte) (HCIPacket, error) {
	if len(b) < 1 {
		return HCIPacket{}, fmt.Errorf("%w: empty HCI packet", kernel.ErrMalformed)
	}
	p := HCIPacket{Type: b[0], Payload: append([]byte(nil), b[1:]...)}
	switch p.Type {
	case HCIPacketCommand:
		if _, err := DecodeHCICommand(b); err != nil {
			return HCIPacket{}, err
		}
	case HCIPacketACL:
		if _, err := DecodeHCIACL(b); err != nil {
			return HCIPacket{}, err
		}
	case HCIPacketEvent:
		if _, err := DecodeHCIEvent(b); err != nil {
			return HCIPacket{}, err
		}
	case HCIPacketSCO, HCIPacketISO:
		// Framing only.
	default:
		return HCIPacket{}, fmt.Errorf("%w: HCI packet type %#02x", kernel.ErrMalformed, p.Type)
	}
	return p, nil
}

// ReadHCIPacket reads one H4 packet from a stream.
func ReadHCIPacket(r io.Reader) (HCIPacket, error) {
	var typeByte [1]byte
	if _, err := io.ReadFull(r, typeByte[:]); err != nil {
		return HCIPacket{}, err
	}
	read := func(n int) ([]byte, error) {
		buf := make([]byte, n)
		_, err := io.ReadFull(r, buf)
		return buf, err
	}
	switch typeByte[0] {
	case HCIPacketCommand:
		hdr, err := read(3)
		if err != nil {
			return HCIPacket{}, err
		}
		params, err := read(int(hdr[2]))
		if err != nil {
			return HCIPacket{}, err
		}
		return HCIPacket{Type: HCIPacketCommand, Payload: append(hdr, params...)}, nil
	case HCIPacketACL:
		hdr, err := read(4)
		if err != nil {
			return HCIPacket{}, err
		}
		data, err := read(int(binary.LittleEndian.Uint16(hdr[2:4])))
		if err != nil {
			return HCIPacket{}, err
		}
		return HCIPacket{Type: HCIPacketACL, Payload: append(hdr, data...)}, nil
	case HCIPacketEvent:
		hdr, err := read(2)
		if err != nil {
			return HCIPacket{}, err
		}
		params, err := read(int(hdr[1]))
		if err != nil {
			return HCIPacket{}, err
		}
		return HCIPacket{Type: HCIPacketEvent, Payload: append(hdr, params...)}, nil
	case HCIPacketSCO:
		hdr, err := read(3)
		if err != nil {
			return HCIPacket{}, err
		}
		data, err := read(int(hdr[2]))
		if err != nil {
			return HCIPacket{}, err
		}
		return HCIPacket{Type: HCIPacketSCO, Payload: append(hdr, data...)}, nil
	}
	return HCIPacket{}, fmt.Errorf("%w: HCI packet type %#02x", kernel.ErrMalformed, typeByte[0])
}

// WriteHCIPacket writes one H4 packet to a stream.
func WriteHCIPacket(w io.Writer, p HCIPacket) error {
	b, err := EncodeHCIPacket(p)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// HCICommand is a command packet: opcode + parameters.
type HCICommand struct {
	Opcode uint16
	Params []byte
}

// EncodeHCICommand builds a full H4 command packet.
func EncodeHCICommand(cmd HCICommand) ([]byte, error) {
	if len(cmd.Params) > 255 {
		return nil, fmt.Errorf("%w: HCI command params %d bytes", kernel.ErrTooLarge, len(cmd.Params))
	}
	out := []byte{HCIPacketCommand}
	out = binary.LittleEndian.AppendUint16(out, cmd.Opcode)
	out = append(out, byte(len(cmd.Params)))
	return append(out, cmd.Params...), nil
}

// DecodeHCICommand parses a full H4 command packet.
func DecodeHCICommand(b []byte) (HCICommand, error) {
	if len(b) < 4 || b[0] != HCIPacketCommand {
		return HCICommand{}, fmt.Errorf("%w: not an HCI command packet", kernel.ErrMalformed)
	}
	if int(b[3]) != len(b)-4 {
		return HCICommand{}, fmt.Errorf("%w: HCI command param length %d != %d", kernel.ErrMalformed, b[3], len(b)-4)
	}
	return HCICommand{
		Opcode: binary.LittleEndian.Uint16(b[1:3]),
		Params: append([]byte(nil), b[4:]...),
	}, nil
}

// HCIEvent is an event packet: code + parameters.
type HCIEvent struct {
	Code   byte
	Params []byte
}

// EncodeHCIEvent builds a full H4 event packet.
func EncodeHCIEvent(ev HCIEvent) ([]byte, error) {
	if len(ev.Params) > 255 {
		return nil, fmt.Errorf("%w: HCI event params %d bytes", kernel.ErrTooLarge, len(ev.Params))
	}
	return append([]byte{HCIPacketEvent, ev.Code, byte(len(ev.Params))}, ev.Params...), nil
}

// DecodeHCIEvent parses a full H4 event packet.
func DecodeHCIEvent(b []byte) (HCIEvent, error) {
	if len(b) < 3 || b[0] != HCIPacketEvent {
		return HCIEvent{}, fmt.Errorf("%w: not an HCI event packet", kernel.ErrMalformed)
	}
	if int(b[2]) != len(b)-3 {
		return HCIEvent{}, fmt.Errorf("%w: HCI event param length %d != %d", kernel.ErrMalformed, b[2], len(b)-3)
	}
	return HCIEvent{Code: b[1], Params: append([]byte(nil), b[3:]...)}, nil
}

// HCIACLData is an ACL data packet.
type HCIACLData struct {
	Handle uint16 // 12 bits
	PBFlag byte   // packet boundary flag, 2 bits
	BCFlag byte   // broadcast flag, 2 bits
	Data   []byte
}

// EncodeHCIACL builds a full H4 ACL packet.
func EncodeHCIACL(a HCIACLData) ([]byte, error) {
	if a.Handle > 0x0FFF || a.PBFlag > 3 || a.BCFlag > 3 {
		return nil, fmt.Errorf("%w: ACL handle/flags out of range", kernel.ErrMalformed)
	}
	if len(a.Data) > 0xFFFF {
		return nil, fmt.Errorf("%w: ACL data %d bytes", kernel.ErrTooLarge, len(a.Data))
	}
	out := []byte{HCIPacketACL}
	out = binary.LittleEndian.AppendUint16(out,
		a.Handle|uint16(a.PBFlag)<<12|uint16(a.BCFlag)<<14)
	out = binary.LittleEndian.AppendUint16(out, uint16(len(a.Data)))
	return append(out, a.Data...), nil
}

// DecodeHCIACL parses a full H4 ACL packet.
func DecodeHCIACL(b []byte) (HCIACLData, error) {
	if len(b) < 5 || b[0] != HCIPacketACL {
		return HCIACLData{}, fmt.Errorf("%w: not an HCI ACL packet", kernel.ErrMalformed)
	}
	n := int(binary.LittleEndian.Uint16(b[3:5]))
	if n != len(b)-5 {
		return HCIACLData{}, fmt.Errorf("%w: ACL data length %d != %d", kernel.ErrMalformed, n, len(b)-5)
	}
	handleField := binary.LittleEndian.Uint16(b[1:3])
	return HCIACLData{
		Handle: handleField & 0x0FFF,
		PBFlag: byte(handleField >> 12 & 0x03),
		BCFlag: byte(handleField >> 14 & 0x03),
		Data:   append([]byte(nil), b[5:]...),
	}, nil
}

// --- command parameter structures -------------------------------------
// Addresses in HCI parameters are little-endian (least significant
// octet first) — the reverse of display order. Struct fields here
// keep wire order to stay byte-exact; use ReverseAddress to convert.

// ReverseAddress converts between display and wire address order.
func ReverseAddress(addr [6]byte) [6]byte {
	var out [6]byte
	for i, v := range addr {
		out[5-i] = v
	}
	return out
}

// LEAdvertisingParameters is LE Set Advertising Parameters.
type LEAdvertisingParameters struct {
	IntervalMin     uint16 // units of 0.625ms
	IntervalMax     uint16
	Type            byte // 0=ADV_IND, 1=ADV_DIRECT_IND, 2=ADV_SCAN_IND, 3=ADV_NONCONN_IND
	OwnAddressType  byte
	PeerAddressType byte
	PeerAddress     [6]byte // wire order
	ChannelMap      byte    // bits 37/38/39
	FilterPolicy    byte
}

// EncodeLEAdvertisingParameters / Decode... codec the 15-byte params.
func EncodeLEAdvertisingParameters(p LEAdvertisingParameters) []byte {
	out := binary.LittleEndian.AppendUint16(nil, p.IntervalMin)
	out = binary.LittleEndian.AppendUint16(out, p.IntervalMax)
	out = append(out, p.Type, p.OwnAddressType, p.PeerAddressType)
	out = append(out, p.PeerAddress[:]...)
	return append(out, p.ChannelMap, p.FilterPolicy)
}

func DecodeLEAdvertisingParameters(b []byte) (LEAdvertisingParameters, error) {
	if len(b) != 15 {
		return LEAdvertisingParameters{}, fmt.Errorf("%w: advertising parameters %d bytes, want 15", kernel.ErrMalformed, len(b))
	}
	p := LEAdvertisingParameters{
		IntervalMin: binary.LittleEndian.Uint16(b[0:2]),
		IntervalMax: binary.LittleEndian.Uint16(b[2:4]),
		Type:        b[4], OwnAddressType: b[5], PeerAddressType: b[6],
		ChannelMap: b[13], FilterPolicy: b[14],
	}
	copy(p.PeerAddress[:], b[7:13])
	return p, nil
}

// LEAdvertisingDataParams builds LE Set Advertising Data params
// (length + 31 bytes, zero-padded).
func LEAdvertisingDataParams(data []byte) ([]byte, error) {
	if len(data) > 31 {
		return nil, fmt.Errorf("%w: advertising data %d bytes, max 31", kernel.ErrTooLarge, len(data))
	}
	out := make([]byte, 32)
	out[0] = byte(len(data))
	copy(out[1:], data)
	return out, nil
}

// ParseLEAdvertisingDataParams extracts advertising data.
func ParseLEAdvertisingDataParams(b []byte) ([]byte, error) {
	if len(b) != 32 || int(b[0]) > 31 {
		return nil, fmt.Errorf("%w: advertising data params", kernel.ErrMalformed)
	}
	return append([]byte(nil), b[1:1+int(b[0])]...), nil
}

// LEScanParameters is LE Set Scan Parameters.
type LEScanParameters struct {
	Type           byte // 0=passive, 1=active
	Interval       uint16
	Window         uint16
	OwnAddressType byte
	FilterPolicy   byte
}

// EncodeLEScanParameters / Decode... codec the 7-byte params.
func EncodeLEScanParameters(p LEScanParameters) []byte {
	out := []byte{p.Type}
	out = binary.LittleEndian.AppendUint16(out, p.Interval)
	out = binary.LittleEndian.AppendUint16(out, p.Window)
	return append(out, p.OwnAddressType, p.FilterPolicy)
}

func DecodeLEScanParameters(b []byte) (LEScanParameters, error) {
	if len(b) != 7 {
		return LEScanParameters{}, fmt.Errorf("%w: scan parameters %d bytes, want 7", kernel.ErrMalformed, len(b))
	}
	return LEScanParameters{
		Type: b[0], Interval: binary.LittleEndian.Uint16(b[1:3]),
		Window:         binary.LittleEndian.Uint16(b[3:5]),
		OwnAddressType: b[5], FilterPolicy: b[6],
	}, nil
}

// LECreateConnectionParams is LE Create Connection.
type LECreateConnectionParams struct {
	ScanInterval       uint16
	ScanWindow         uint16
	InitiatorFilter    byte
	PeerAddressType    byte
	PeerAddress        [6]byte // wire order
	OwnAddressType     byte
	ConnIntervalMin    uint16
	ConnIntervalMax    uint16
	ConnLatency        uint16
	SupervisionTimeout uint16
	MinCELength        uint16
	MaxCELength        uint16
}

// EncodeLECreateConnectionParams / Decode... codec the 25-byte params.
func EncodeLECreateConnectionParams(p LECreateConnectionParams) []byte {
	out := binary.LittleEndian.AppendUint16(nil, p.ScanInterval)
	out = binary.LittleEndian.AppendUint16(out, p.ScanWindow)
	out = append(out, p.InitiatorFilter, p.PeerAddressType)
	out = append(out, p.PeerAddress[:]...)
	out = append(out, p.OwnAddressType)
	for _, v := range []uint16{p.ConnIntervalMin, p.ConnIntervalMax, p.ConnLatency,
		p.SupervisionTimeout, p.MinCELength, p.MaxCELength} {
		out = binary.LittleEndian.AppendUint16(out, v)
	}
	return out
}

func DecodeLECreateConnectionParams(b []byte) (LECreateConnectionParams, error) {
	if len(b) != 25 {
		return LECreateConnectionParams{}, fmt.Errorf("%w: create connection params %d bytes, want 25", kernel.ErrMalformed, len(b))
	}
	p := LECreateConnectionParams{
		ScanInterval:    binary.LittleEndian.Uint16(b[0:2]),
		ScanWindow:      binary.LittleEndian.Uint16(b[2:4]),
		InitiatorFilter: b[4], PeerAddressType: b[5], OwnAddressType: b[12],
		ConnIntervalMin:    binary.LittleEndian.Uint16(b[13:15]),
		ConnIntervalMax:    binary.LittleEndian.Uint16(b[15:17]),
		ConnLatency:        binary.LittleEndian.Uint16(b[17:19]),
		SupervisionTimeout: binary.LittleEndian.Uint16(b[19:21]),
		MinCELength:        binary.LittleEndian.Uint16(b[21:23]),
		MaxCELength:        binary.LittleEndian.Uint16(b[23:25]),
	}
	copy(p.PeerAddress[:], b[6:12])
	return p, nil
}

// LEStartEncryptionParams is LE Start Encryption. LTK is in wire
// (little-endian) order as HCI carries it.
type LEStartEncryptionParams struct {
	Handle uint16
	Rand   [8]byte
	EDIV   uint16
	LTK    [16]byte
}

// EncodeLEStartEncryptionParams / Decode... codec the 28-byte params.
func EncodeLEStartEncryptionParams(p LEStartEncryptionParams) []byte {
	out := binary.LittleEndian.AppendUint16(nil, p.Handle)
	out = append(out, p.Rand[:]...)
	out = binary.LittleEndian.AppendUint16(out, p.EDIV)
	return append(out, p.LTK[:]...)
}

func DecodeLEStartEncryptionParams(b []byte) (LEStartEncryptionParams, error) {
	if len(b) != 28 {
		return LEStartEncryptionParams{}, fmt.Errorf("%w: start encryption params %d bytes, want 28", kernel.ErrMalformed, len(b))
	}
	p := LEStartEncryptionParams{
		Handle: binary.LittleEndian.Uint16(b[0:2]),
		EDIV:   binary.LittleEndian.Uint16(b[10:12]),
	}
	copy(p.Rand[:], b[2:10])
	copy(p.LTK[:], b[12:28])
	return p, nil
}

// --- event parameter structures ---------------------------------------

// CommandComplete is the Command Complete event parameters.
type CommandComplete struct {
	NumCommandPackets byte
	Opcode            uint16
	ReturnParams      []byte // first byte is usually status
}

// ParseCommandComplete / EncodeCommandComplete codec it.
func ParseCommandComplete(ev HCIEvent) (CommandComplete, error) {
	if ev.Code != HCIEventCommandComplete || len(ev.Params) < 3 {
		return CommandComplete{}, fmt.Errorf("%w: not a command complete event", kernel.ErrMalformed)
	}
	return CommandComplete{
		NumCommandPackets: ev.Params[0],
		Opcode:            binary.LittleEndian.Uint16(ev.Params[1:3]),
		ReturnParams:      append([]byte(nil), ev.Params[3:]...),
	}, nil
}

func commandCompleteEvent(opcode uint16, returnParams []byte) []byte {
	params := []byte{1}
	params = binary.LittleEndian.AppendUint16(params, opcode)
	params = append(params, returnParams...)
	b, _ := EncodeHCIEvent(HCIEvent{Code: HCIEventCommandComplete, Params: params})
	return b
}

func commandStatusEvent(status byte, opcode uint16) []byte {
	params := []byte{status, 1}
	params = binary.LittleEndian.AppendUint16(params, opcode)
	b, _ := EncodeHCIEvent(HCIEvent{Code: HCIEventCommandStatus, Params: params})
	return b
}

// LEConnectionComplete is the LE Connection Complete subevent.
type LEConnectionComplete struct {
	Status             byte
	Handle             uint16
	Role               byte // 0=central, 1=peripheral
	PeerAddressType    byte
	PeerAddress        [6]byte // wire order
	ConnInterval       uint16
	ConnLatency        uint16
	SupervisionTimeout uint16
	ClockAccuracy      byte
}

// ParseLEConnectionComplete parses an LE meta event.
func ParseLEConnectionComplete(ev HCIEvent) (LEConnectionComplete, error) {
	if ev.Code != HCIEventLEMeta || len(ev.Params) != 19 || ev.Params[0] != HCILESubConnectionComplete {
		return LEConnectionComplete{}, fmt.Errorf("%w: not an LE connection complete event", kernel.ErrMalformed)
	}
	p := ev.Params
	c := LEConnectionComplete{
		Status: p[1], Handle: binary.LittleEndian.Uint16(p[2:4]),
		Role: p[4], PeerAddressType: p[5],
		ConnInterval:       binary.LittleEndian.Uint16(p[12:14]),
		ConnLatency:        binary.LittleEndian.Uint16(p[14:16]),
		SupervisionTimeout: binary.LittleEndian.Uint16(p[16:18]),
		ClockAccuracy:      p[18],
	}
	copy(c.PeerAddress[:], p[6:12])
	return c, nil
}

func leConnectionCompleteEvent(c LEConnectionComplete) []byte {
	params := []byte{HCILESubConnectionComplete, c.Status}
	params = binary.LittleEndian.AppendUint16(params, c.Handle)
	params = append(params, c.Role, c.PeerAddressType)
	params = append(params, c.PeerAddress[:]...)
	params = binary.LittleEndian.AppendUint16(params, c.ConnInterval)
	params = binary.LittleEndian.AppendUint16(params, c.ConnLatency)
	params = binary.LittleEndian.AppendUint16(params, c.SupervisionTimeout)
	params = append(params, c.ClockAccuracy)
	b, _ := EncodeHCIEvent(HCIEvent{Code: HCIEventLEMeta, Params: params})
	return b
}

// --- loopback controller stub ------------------------------------------

// LoopbackController is an in-memory HCI controller stub: it
// answers the subset commands with Command Complete/Status,
// allocates connection handles for LE Create Connection (followed
// immediately by LE Connection Complete), tracks advertising /
// scanning enable state, and echoes ACL data back on known
// handles. It models no radio behaviour.
type LoopbackController struct {
	mu          sync.Mutex
	BDAddr      [6]byte // wire order; returned by Read BD Addr
	advertising bool
	scanning    bool
	advParams   LEAdvertisingParameters
	advData     []byte
	scanParams  LEScanParameters
	connections map[uint16]LEConnectionComplete
	nextHandle  uint16
}

// NewLoopbackController returns a controller with the given
// (wire-order) BD address.
func NewLoopbackController(bdAddr [6]byte) *LoopbackController {
	return &LoopbackController{BDAddr: bdAddr, connections: map[uint16]LEConnectionComplete{}, nextHandle: 0x0040}
}

// Advertising / Scanning report stub state.
func (c *LoopbackController) Advertising() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.advertising
}
func (c *LoopbackController) Scanning() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.scanning
}

// HandlePacket consumes one H4 packet and returns response packets.
func (c *LoopbackController) HandlePacket(raw []byte) ([][]byte, error) {
	pkt, err := DecodeHCIPacket(raw)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch pkt.Type {
	case HCIPacketACL:
		acl, err := DecodeHCIACL(raw)
		if err != nil {
			return nil, err
		}
		if _, ok := c.connections[acl.Handle]; !ok {
			return nil, nil // unknown handle: drop, as a controller would
		}
		echo, err := EncodeHCIACL(acl)
		if err != nil {
			return nil, err
		}
		return [][]byte{echo}, nil
	case HCIPacketCommand:
		cmd, err := DecodeHCICommand(raw)
		if err != nil {
			return nil, err
		}
		return c.handleCommandLocked(cmd), nil
	}
	return nil, nil
}

func (c *LoopbackController) handleCommandLocked(cmd HCICommand) [][]byte {
	ok := func(extra ...byte) [][]byte {
		return [][]byte{commandCompleteEvent(cmd.Opcode, append([]byte{HCIStatusSuccess}, extra...))}
	}
	invalid := func() [][]byte {
		return [][]byte{commandCompleteEvent(cmd.Opcode, []byte{HCIStatusInvalidParameters})}
	}
	switch cmd.Opcode {
	case HCIReset:
		c.advertising, c.scanning = false, false
		c.connections = map[uint16]LEConnectionComplete{}
		return ok()
	case HCIReadBDAddr:
		return ok(c.BDAddr[:]...)
	case HCISetEventMask, HCILESetEventMask:
		if len(cmd.Params) != 8 {
			return invalid()
		}
		return ok()
	case HCILEReadBufferSize:
		// status, ACL data packet length u16, total ACL packets u8
		return [][]byte{commandCompleteEvent(cmd.Opcode,
			[]byte{HCIStatusSuccess, 0xFB, 0x00, 0x08})}
	case HCILESetRandomAddress:
		if len(cmd.Params) != 6 {
			return invalid()
		}
		copy(c.BDAddr[:], cmd.Params)
		return ok()
	case HCILESetAdvertisingParameters:
		params, err := DecodeLEAdvertisingParameters(cmd.Params)
		if err != nil {
			return invalid()
		}
		c.advParams = params
		return ok()
	case HCILESetAdvertisingData, HCILESetScanResponseData:
		data, err := ParseLEAdvertisingDataParams(cmd.Params)
		if err != nil {
			return invalid()
		}
		c.advData = data
		return ok()
	case HCILESetAdvertiseEnable:
		if len(cmd.Params) != 1 || cmd.Params[0] > 1 {
			return invalid()
		}
		c.advertising = cmd.Params[0] == 1
		return ok()
	case HCILESetScanParameters:
		params, err := DecodeLEScanParameters(cmd.Params)
		if err != nil {
			return invalid()
		}
		c.scanParams = params
		return ok()
	case HCILESetScanEnable:
		if len(cmd.Params) != 2 || cmd.Params[0] > 1 {
			return invalid()
		}
		c.scanning = cmd.Params[0] == 1
		return ok()
	case HCILECreateConnection:
		params, err := DecodeLECreateConnectionParams(cmd.Params)
		if err != nil {
			return invalid()
		}
		handle := c.nextHandle
		c.nextHandle++
		conn := LEConnectionComplete{
			Status: HCIStatusSuccess, Handle: handle, Role: 0,
			PeerAddressType: params.PeerAddressType, PeerAddress: params.PeerAddress,
			ConnInterval: params.ConnIntervalMin, ConnLatency: params.ConnLatency,
			SupervisionTimeout: params.SupervisionTimeout,
		}
		c.connections[handle] = conn
		return [][]byte{
			commandStatusEvent(HCIStatusSuccess, cmd.Opcode),
			leConnectionCompleteEvent(conn),
		}
	case HCILECreateConnectionCancel:
		return ok()
	case HCILEConnectionUpdate:
		if len(cmd.Params) != 14 {
			return invalid()
		}
		handle := binary.LittleEndian.Uint16(cmd.Params[0:2])
		if _, ok := c.connections[handle]; !ok {
			return [][]byte{commandStatusEvent(HCIStatusUnknownConnection, cmd.Opcode)}
		}
		return [][]byte{commandStatusEvent(HCIStatusSuccess, cmd.Opcode)}
	case HCIDisconnect:
		if len(cmd.Params) != 3 {
			return invalid()
		}
		handle := binary.LittleEndian.Uint16(cmd.Params[0:2])
		if _, ok := c.connections[handle]; !ok {
			return [][]byte{commandCompleteEvent(cmd.Opcode, []byte{HCIStatusUnknownConnection})}
		}
		delete(c.connections, handle)
		disconnParams := []byte{HCIStatusSuccess}
		disconnParams = binary.LittleEndian.AppendUint16(disconnParams, handle)
		disconnParams = append(disconnParams, cmd.Params[2])
		disconn, _ := EncodeHCIEvent(HCIEvent{Code: HCIEventDisconnectionComplete, Params: disconnParams})
		return [][]byte{commandStatusEvent(HCIStatusSuccess, cmd.Opcode), disconn}
	case HCILEStartEncryption:
		params, err := DecodeLEStartEncryptionParams(cmd.Params)
		if err != nil {
			return invalid()
		}
		if _, ok := c.connections[params.Handle]; !ok {
			return [][]byte{commandStatusEvent(HCIStatusUnknownConnection, cmd.Opcode)}
		}
		encParams := []byte{HCIStatusSuccess}
		encParams = binary.LittleEndian.AppendUint16(encParams, params.Handle)
		encParams = append(encParams, 1) // encryption enabled
		enc, _ := EncodeHCIEvent(HCIEvent{Code: HCIEventEncryptionChange, Params: encParams})
		return [][]byte{commandStatusEvent(HCIStatusSuccess, cmd.Opcode), enc}
	case HCILELongTermKeyRequestReply:
		if len(cmd.Params) != 18 {
			return invalid()
		}
		handle := binary.LittleEndian.Uint16(cmd.Params[0:2])
		return [][]byte{commandCompleteEvent(cmd.Opcode,
			append([]byte{HCIStatusSuccess}, byte(handle), byte(handle>>8)))}
	case HCILELongTermKeyRequestNegReply:
		if len(cmd.Params) != 2 {
			return invalid()
		}
		handle := binary.LittleEndian.Uint16(cmd.Params[0:2])
		return [][]byte{commandCompleteEvent(cmd.Opcode,
			append([]byte{HCIStatusSuccess}, byte(handle), byte(handle>>8)))}
	}
	return [][]byte{commandCompleteEvent(cmd.Opcode, []byte{HCIStatusUnknownCommand})}
}

// Serve runs the controller over a stream (e.g. net.Pipe) until
// the stream closes or errors.
func (c *LoopbackController) Serve(rw io.ReadWriter) error {
	for {
		pkt, err := ReadHCIPacket(rw)
		if err != nil {
			return err
		}
		raw, err := EncodeHCIPacket(pkt)
		if err != nil {
			return err
		}
		responses, err := c.HandlePacket(raw)
		if err != nil {
			continue
		}
		for _, resp := range responses {
			if _, err := rw.Write(resp); err != nil {
				return err
			}
		}
	}
}
