package bacnet

import (
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// BBMD / foreign-device subset (ASHRAE 135 Annex J): BVLC functions
// for the Broadcast Distribution Table (BDT) and Foreign Device
// Table (FDT), registration with TTL, and broadcast distribution.
//
// BBMD is a pure state machine: Handle(src, frame) consumes one BVLC
// frame and returns the actions the caller must perform (send a
// frame to a peer, deliver/broadcast locally). No sockets are owned
// here, so the same code runs over UDP in production and in-memory
// in tests. ServeBBMDUDP is a thin UDP wrapper.
//
// Honest limits: no BDT/FDT persistence, no broadcast-mask routing
// beyond carrying the mask in entries (distribution goes to every
// BDT/FDT peer — correct for the common all-ones mask, over-broad
// for directed-broadcast masks), no source-address validation
// beyond the caller's src, and foreign-device TTLs are enforced
// lazily on Handle/snapshot rather than by a timer.

// BVLC function codes (Annex J). BVLCUnicast/BVLCBroadcast are in
// bacnet.go.
const (
	BVLCResult                = 0x00
	BVLCWriteBDT              = 0x01
	BVLCReadBDT               = 0x02
	BVLCReadBDTAck            = 0x03
	BVLCForwardedNPDU         = 0x04
	BVLCRegisterForeignDevice = 0x05
	BVLCReadFDT               = 0x06
	BVLCReadFDTAck            = 0x07
	BVLCDeleteFDTEntry        = 0x08
	BVLCDistributeBroadcast   = 0x09
	// 0x0A Original-Unicast-NPDU, 0x0B Original-Broadcast-NPDU.
)

// BVLC-Result codes (Annex J): 0 = ACK, 0x10..0x60 = NAK per function.
const (
	BVLCResultACK                    = 0x0000
	BVLCResultWriteBDTNAK            = 0x0010
	BVLCResultReadBDTNAK             = 0x0020
	BVLCResultRegisterForeignDevNAK  = 0x0030
	BVLCResultReadFDTNAK             = 0x0040
	BVLCResultDeleteFDTEntryNAK      = 0x0050
	BVLCResultDistributeBroadcastNAK = 0x0060
)

// BDTEntry is one Broadcast Distribution Table entry: peer BBMD
// address (IPv4 + UDP port, 6 octets) and broadcast distribution
// mask.
type BDTEntry struct {
	Address       [6]byte
	BroadcastMask [4]byte
}

// FDTEntry is one Foreign Device Table entry.
type FDTEntry struct {
	Address   [6]byte
	TTL       uint16 // seconds granted at registration
	Remaining uint16 // seconds left (snapshot/Read-FDT-Ack)
}

// BBMDAddr builds a 6-octet B/IP address from an IPv4 string + port.
func BBMDAddr(ip string, port uint16) ([6]byte, error) {
	var a [6]byte
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.To4() == nil {
		return a, fmt.Errorf("bacnet: bad IPv4 address %q: %w", ip, kernel.ErrMalformed)
	}
	copy(a[0:4], parsed.To4())
	binary.BigEndian.PutUint16(a[4:6], port)
	return a, nil
}

// String renders a 6-octet B/IP address as ip:port.
func BBMDAddrString(a [6]byte) string {
	return fmt.Sprintf("%d.%d.%d.%d:%d", a[0], a[1], a[2], a[3],
		binary.BigEndian.Uint16(a[4:6]))
}

// BBMDActionKind classifies what the caller must do with an action.
type BBMDActionKind int

const (
	// BBMDActionSend: send Frame to Dest.
	BBMDActionSend BBMDActionKind = iota
	// BBMDActionLocalBroadcast: broadcast Frame (Original-Broadcast)
	// on the local B/IP network and/or deliver to the local stack.
	BBMDActionLocalBroadcast
	// BBMDActionLocalDeliver: deliver Frame's NPDU to the local stack
	// (it arrived via Forwarded-NPDU; do not re-forward to BDT).
	BBMDActionLocalDeliver
)

// BBMDAction is one output of BBMD.Handle.
type BBMDAction struct {
	Kind  BBMDActionKind
	Dest  [6]byte // for BBMDActionSend
	Frame []byte  // complete BVLC frame
}

type fdtRecord struct {
	ttl     uint16
	expires time.Time
}

// BBMD is the broadcast-distribution state machine.
type BBMD struct {
	mu  sync.Mutex
	bdt []BDTEntry
	fdt map[[6]byte]fdtRecord
	// Now supplies the clock (TTL expiry); nil = time.Now.
	Now func() time.Time
	// MaxForeignDevices caps FDT size (0 = 128 default). Registrations
	// beyond the cap get a Register-Foreign-Device NAK.
	MaxForeignDevices int
}

// NewBBMD creates a BBMD with an initial BDT (may be nil).
func NewBBMD(bdt []BDTEntry) *BBMD {
	return &BBMD{bdt: append([]BDTEntry(nil), bdt...),
		fdt: map[[6]byte]fdtRecord{}}
}

func (b *BBMD) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

func (b *BBMD) purgeLocked(now time.Time) {
	for addr, rec := range b.fdt {
		if !now.Before(rec.expires) {
			delete(b.fdt, addr)
		}
	}
}

// BDT returns a snapshot of the Broadcast Distribution Table.
func (b *BBMD) BDT() []BDTEntry {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]BDTEntry(nil), b.bdt...)
}

// SetBDT replaces the BDT (same as a Write-BDT from a peer).
func (b *BBMD) SetBDT(entries []BDTEntry) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.bdt = append([]BDTEntry(nil), entries...)
}

// ForeignDevices returns a snapshot of unexpired FDT entries.
func (b *BBMD) ForeignDevices() []FDTEntry {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	b.purgeLocked(now)
	out := make([]FDTEntry, 0, len(b.fdt))
	for addr, rec := range b.fdt {
		rem := int(rec.expires.Sub(now) / time.Second)
		if rem < 0 {
			rem = 0
		}
		out = append(out, FDTEntry{Address: addr, TTL: rec.ttl,
			Remaining: uint16(rem)})
	}
	return out
}

func bvlcFrame(function byte, payload []byte) []byte {
	out, _ := EncodeBVLC(function, payload)
	return out
}

func resultAction(dest [6]byte, code uint16) BBMDAction {
	payload := binary.BigEndian.AppendUint16(nil, code)
	return BBMDAction{Kind: BBMDActionSend, Dest: dest,
		Frame: bvlcFrame(BVLCResult, payload)}
}

// distributeLocked builds Forwarded-NPDU actions for a broadcast
// NPDU originating at src: to every BDT peer (unless fromBDT, i.e.
// it already arrived via Forwarded-NPDU — forwarding again would
// loop) and every foreign device except src, plus a local
// broadcast/deliver action.
func (b *BBMD) distributeLocked(src [6]byte, npdu []byte, fromBDT bool) []BBMDAction {
	payload := append(append([]byte(nil), src[:]...), npdu...)
	fwd := bvlcFrame(BVLCForwardedNPDU, payload)
	var actions []BBMDAction
	if !fromBDT {
		for _, e := range b.bdt {
			if e.Address == src {
				continue
			}
			actions = append(actions, BBMDAction{Kind: BBMDActionSend,
				Dest: e.Address, Frame: fwd})
		}
	}
	for addr := range b.fdt {
		if addr == src {
			continue
		}
		actions = append(actions, BBMDAction{Kind: BBMDActionSend,
			Dest: addr, Frame: fwd})
	}
	kind := BBMDActionLocalBroadcast
	if fromBDT {
		kind = BBMDActionLocalDeliver
	}
	actions = append(actions, BBMDAction{Kind: kind,
		Frame: bvlcFrame(BVLCBroadcast, npdu)})
	return actions
}

// Handle consumes one BVLC frame from src and returns actions.
// Unknown/unsupported functions are an error (no actions).
func (b *BBMD) Handle(src [6]byte, frame []byte) ([]BBMDAction, error) {
	function, payload, err := DecodeBVLC(frame)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	b.purgeLocked(now)
	switch function {
	case BVLCWriteBDT:
		if len(payload)%10 != 0 {
			return []BBMDAction{resultAction(src, BVLCResultWriteBDTNAK)}, nil
		}
		var entries []BDTEntry
		for off := 0; off < len(payload); off += 10 {
			var e BDTEntry
			copy(e.Address[:], payload[off:off+6])
			copy(e.BroadcastMask[:], payload[off+6:off+10])
			entries = append(entries, e)
		}
		b.bdt = entries
		return []BBMDAction{resultAction(src, BVLCResultACK)}, nil
	case BVLCReadBDT:
		var body []byte
		for _, e := range b.bdt {
			body = append(body, e.Address[:]...)
			body = append(body, e.BroadcastMask[:]...)
		}
		return []BBMDAction{{Kind: BBMDActionSend, Dest: src,
			Frame: bvlcFrame(BVLCReadBDTAck, body)}}, nil
	case BVLCRegisterForeignDevice:
		if len(payload) != 2 {
			return []BBMDAction{resultAction(src, BVLCResultRegisterForeignDevNAK)}, nil
		}
		ttl := binary.BigEndian.Uint16(payload)
		maxFD := b.MaxForeignDevices
		if maxFD == 0 {
			maxFD = 128
		}
		if _, exists := b.fdt[src]; !exists && len(b.fdt) >= maxFD {
			return []BBMDAction{resultAction(src, BVLCResultRegisterForeignDevNAK)}, nil
		}
		// Annex J: the BBMD adds a grace period (30s) to the TTL.
		b.fdt[src] = fdtRecord{ttl: ttl,
			expires: now.Add(time.Duration(ttl)*time.Second + 30*time.Second)}
		return []BBMDAction{resultAction(src, BVLCResultACK)}, nil
	case BVLCReadFDT:
		var body []byte
		for addr, rec := range b.fdt {
			rem := int(rec.expires.Sub(now) / time.Second)
			if rem < 0 {
				rem = 0
			}
			body = append(body, addr[:]...)
			body = binary.BigEndian.AppendUint16(body, rec.ttl)
			body = binary.BigEndian.AppendUint16(body, uint16(rem))
		}
		return []BBMDAction{{Kind: BBMDActionSend, Dest: src,
			Frame: bvlcFrame(BVLCReadFDTAck, body)}}, nil
	case BVLCDeleteFDTEntry:
		if len(payload) != 6 {
			return []BBMDAction{resultAction(src, BVLCResultDeleteFDTEntryNAK)}, nil
		}
		var addr [6]byte
		copy(addr[:], payload)
		delete(b.fdt, addr)
		return []BBMDAction{resultAction(src, BVLCResultACK)}, nil
	case BVLCDistributeBroadcast:
		// Foreign device asking us to distribute its broadcast.
		// Only registered foreign devices may use this (Annex J);
		// unregistered senders get a NAK, not silent distribution.
		if _, ok := b.fdt[src]; !ok {
			return []BBMDAction{resultAction(src, BVLCResultDistributeBroadcastNAK)}, nil
		}
		return b.distributeLocked(src, payload, false), nil
	case BVLCBroadcast:
		// Original-Broadcast from the local network: distribute.
		return b.distributeLocked(src, payload, false), nil
	case BVLCForwardedNPDU:
		if len(payload) < 6 {
			return nil, fmt.Errorf("bacnet: short Forwarded-NPDU: %w", kernel.ErrMalformed)
		}
		var orig [6]byte
		copy(orig[:], payload[:6])
		return b.distributeLocked(orig, payload[6:], true), nil
	case BVLCUnicast:
		// Not a BBMD function; deliver locally.
		return []BBMDAction{{Kind: BBMDActionLocalDeliver, Frame: frame}}, nil
	}
	return nil, fmt.Errorf("bacnet: unsupported BVLC function 0x%02x: %w",
		function, kernel.ErrMalformed)
}

// --- Client-side frame builders (foreign device / manager) ---

// EncodeRegisterForeignDevice builds a Register-Foreign-Device frame
// with the given TTL in seconds.
func EncodeRegisterForeignDevice(ttl uint16) []byte {
	return bvlcFrame(BVLCRegisterForeignDevice,
		binary.BigEndian.AppendUint16(nil, ttl))
}

// EncodeReadBDT builds a Read-BDT frame.
func EncodeReadBDT() []byte { return bvlcFrame(BVLCReadBDT, nil) }

// EncodeWriteBDT builds a Write-BDT frame replacing the peer's BDT.
func EncodeWriteBDT(entries []BDTEntry) []byte {
	var body []byte
	for _, e := range entries {
		body = append(body, e.Address[:]...)
		body = append(body, e.BroadcastMask[:]...)
	}
	return bvlcFrame(BVLCWriteBDT, body)
}

// EncodeReadFDT builds a Read-FDT frame.
func EncodeReadFDT() []byte { return bvlcFrame(BVLCReadFDT, nil) }

// EncodeDeleteFDTEntry builds a Delete-FDT-Entry frame for addr.
func EncodeDeleteFDTEntry(addr [6]byte) []byte {
	return bvlcFrame(BVLCDeleteFDTEntry, addr[:])
}

// EncodeDistributeBroadcast builds a Distribute-Broadcast-To-Network
// frame carrying npdu (foreign-device broadcast origination).
func EncodeDistributeBroadcast(npdu []byte) []byte {
	return bvlcFrame(BVLCDistributeBroadcast, npdu)
}

// DecodeBVLCResult parses a BVLC-Result frame's code.
func DecodeBVLCResult(frame []byte) (uint16, error) {
	function, payload, err := DecodeBVLC(frame)
	if err != nil {
		return 0, err
	}
	if function != BVLCResult || len(payload) != 2 {
		return 0, fmt.Errorf("bacnet: not a BVLC-Result frame: %w", kernel.ErrMalformed)
	}
	return binary.BigEndian.Uint16(payload), nil
}

// DecodeReadBDTAck parses a Read-BDT-Ack frame into entries.
func DecodeReadBDTAck(frame []byte) ([]BDTEntry, error) {
	function, payload, err := DecodeBVLC(frame)
	if err != nil {
		return nil, err
	}
	if function != BVLCReadBDTAck || len(payload)%10 != 0 {
		return nil, fmt.Errorf("bacnet: not a Read-BDT-Ack frame: %w", kernel.ErrMalformed)
	}
	var out []BDTEntry
	for off := 0; off < len(payload); off += 10 {
		var e BDTEntry
		copy(e.Address[:], payload[off:off+6])
		copy(e.BroadcastMask[:], payload[off+6:off+10])
		out = append(out, e)
	}
	return out, nil
}

// DecodeReadFDTAck parses a Read-FDT-Ack frame into entries.
func DecodeReadFDTAck(frame []byte) ([]FDTEntry, error) {
	function, payload, err := DecodeBVLC(frame)
	if err != nil {
		return nil, err
	}
	if function != BVLCReadFDTAck || len(payload)%10 != 0 {
		return nil, fmt.Errorf("bacnet: not a Read-FDT-Ack frame: %w", kernel.ErrMalformed)
	}
	var out []FDTEntry
	for off := 0; off < len(payload); off += 10 {
		var e FDTEntry
		copy(e.Address[:], payload[off:off+6])
		e.TTL = binary.BigEndian.Uint16(payload[off+6:])
		e.Remaining = binary.BigEndian.Uint16(payload[off+8:])
		out = append(out, e)
	}
	return out, nil
}

// ServeBBMDUDP runs bbmd on a UDP socket: each datagram goes through
// Handle; Send actions are written to their Dest, local actions are
// passed to onLocal (may be nil). Caller closes the conn.
func ServeBBMDUDP(addr string, bbmd *BBMD, onLocal func(BBMDAction)) (*net.UDPConn, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, err
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, srcAddr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			var src [6]byte
			if ip4 := srcAddr.IP.To4(); ip4 != nil {
				copy(src[0:4], ip4)
				binary.BigEndian.PutUint16(src[4:6], uint16(srcAddr.Port))
			}
			actions, err := bbmd.Handle(src, append([]byte(nil), buf[:n]...))
			if err != nil {
				continue
			}
			for _, a := range actions {
				switch a.Kind {
				case BBMDActionSend:
					dst := &net.UDPAddr{
						IP:   net.IPv4(a.Dest[0], a.Dest[1], a.Dest[2], a.Dest[3]),
						Port: int(binary.BigEndian.Uint16(a.Dest[4:6])),
					}
					_, _ = conn.WriteToUDP(a.Frame, dst)
				default:
					if onLocal != nil {
						onLocal(a)
					}
				}
			}
		}
	}()
	return conn, nil
}
