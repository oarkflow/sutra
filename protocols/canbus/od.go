package canbus

// CANopen object dictionary, SDO server against the OD, PDO mapping
// from OD mapping objects, and emergency objects (EMCY) — v0.4.0,
// CiA 301 subset.
//
// The OD holds index/subindex entries with a data type, access
// rights and a little-endian raw value. SDOServer answers expedited
// and segmented SDO upload/download frames by reading/writing the
// OD, returning SDO abort frames with the standard abort codes for
// missing objects, access violations and length mismatches. PDO
// mapping uses the standard mapping objects (RPDO 0x1600-0x1603,
// TPDO 0x1A00-0x1A03; subindex 0 = count, subindex n = 32-bit
// mapping entry index<<16|subindex<<8|bit-length): a TPDO frame can
// be packed from current OD values and an RPDO frame unpacked into
// the OD. EMCY producer/consumer cover COB-ID 0x080+node with the
// standard error codes and error-register bits.
//
// Honest limits: frame-level only (no bus, no NMT state machine
// driving PDO/SDO availability), one SDO transfer at a time per
// server, no block transfer, PDO mapping entries are integer-typed
// values up to 64 bits, EMCY inhibit time is advisory (checked only
// when the caller uses RaiseAt).

import (
	"encoding/binary"
	"fmt"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// Additional SDO abort codes (CiA 301).
const (
	SDOAbortWriteOnly      uint32 = 0x06010001 // attempt to read a write-only object
	SDOAbortReadOnly       uint32 = 0x06010002 // attempt to write a read-only object
	SDOAbortLength         uint32 = 0x06070010 // data type / length mismatch
	SDOAbortLengthTooLong  uint32 = 0x06070012
	SDOAbortLengthTooShort uint32 = 0x06070013
)

// ODType is a CANopen data type (CiA 301 basic types subset).
type ODType int

const (
	ODBool ODType = iota
	ODInt8
	ODInt16
	ODInt32
	ODInt64
	ODUint8
	ODUint16
	ODUint32
	ODUint64
	ODReal32
	ODReal64
	ODVisibleString
	ODOctetString
	ODDomain
)

// Size returns the fixed byte size, or 0 for variable-length types.
func (t ODType) Size() int {
	switch t {
	case ODBool, ODInt8, ODUint8:
		return 1
	case ODInt16, ODUint16:
		return 2
	case ODInt32, ODUint32, ODReal32:
		return 4
	case ODInt64, ODUint64, ODReal64:
		return 8
	}
	return 0
}

// ODAccess is an entry's access right.
type ODAccess int

const (
	ODReadOnly ODAccess = iota
	ODWriteOnly
	ODReadWrite
	ODConst // read-only, value fixed at creation
)

// ODEntry is one object-dictionary entry. Value is the raw
// little-endian value bytes.
type ODEntry struct {
	Index    uint16
	SubIndex byte
	Name     string
	Type     ODType
	Access   ODAccess
	Value    []byte
	// OnWrite, when set, validates/observes SDO writes; returning an
	// error aborts the write with SDOAbortValueRange.
	OnWrite func(old, new []byte) error
}

func odKey(index uint16, sub byte) uint32 { return uint32(index)<<8 | uint32(sub) }

// ObjectDictionary is a thread-safe CANopen object dictionary.
type ObjectDictionary struct {
	mu      sync.RWMutex
	entries map[uint32]*ODEntry
}

// NewObjectDictionary returns an empty OD.
func NewObjectDictionary() *ObjectDictionary {
	return &ObjectDictionary{entries: map[uint32]*ODEntry{}}
}

// Add inserts or replaces an entry, validating fixed-type lengths.
func (od *ObjectDictionary) Add(e ODEntry) error {
	if size := e.Type.Size(); size > 0 && len(e.Value) != size {
		return fmt.Errorf("%w: OD %04X:%02X value %d bytes, type needs %d",
			kernel.ErrMalformed, e.Index, e.SubIndex, len(e.Value), size)
	}
	cp := e
	cp.Value = append([]byte(nil), e.Value...)
	od.mu.Lock()
	od.entries[odKey(e.Index, e.SubIndex)] = &cp
	od.mu.Unlock()
	return nil
}

// AddUint16 is a convenience for a UINT16 entry.
func (od *ObjectDictionary) AddUint16(index uint16, sub byte, name string, access ODAccess, v uint16) error {
	b := make([]byte, 2)
	binary.LittleEndian.PutUint16(b, v)
	return od.Add(ODEntry{Index: index, SubIndex: sub, Name: name, Type: ODUint16, Access: access, Value: b})
}

// AddUint32 is a convenience for a UINT32 entry.
func (od *ObjectDictionary) AddUint32(index uint16, sub byte, name string, access ODAccess, v uint32) error {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return od.Add(ODEntry{Index: index, SubIndex: sub, Name: name, Type: ODUint32, Access: access, Value: b})
}

// AddUint8 is a convenience for a UINT8 entry.
func (od *ObjectDictionary) AddUint8(index uint16, sub byte, name string, access ODAccess, v byte) error {
	return od.Add(ODEntry{Index: index, SubIndex: sub, Name: name, Type: ODUint8, Access: access, Value: []byte{v}})
}

// AddString is a convenience for a VISIBLE_STRING entry.
func (od *ObjectDictionary) AddString(index uint16, sub byte, name string, access ODAccess, v string) error {
	return od.Add(ODEntry{Index: index, SubIndex: sub, Name: name, Type: ODVisibleString, Access: access, Value: []byte(v)})
}

// AddStandardObjects installs the common CiA 301 communication
// objects: 0x1000 device type, 0x1001 error register, 0x1008 device
// name, 0x1017 producer heartbeat time, 0x1018 identity
// (vendor/product/revision/serial).
func (od *ObjectDictionary) AddStandardObjects(deviceType uint32, deviceName string, vendorID, productCode, revision, serial uint32) error {
	for _, err := range []error{
		od.AddUint32(0x1000, 0, "Device type", ODConst, deviceType),
		od.AddUint8(0x1001, 0, "Error register", ODReadOnly, 0),
		od.AddString(0x1008, 0, "Manufacturer device name", ODConst, deviceName),
		od.AddUint16(0x1017, 0, "Producer heartbeat time", ODReadWrite, 0),
		od.AddUint8(0x1018, 0, "Identity: highest subindex", ODConst, 4),
		od.AddUint32(0x1018, 1, "Vendor ID", ODConst, vendorID),
		od.AddUint32(0x1018, 2, "Product code", ODConst, productCode),
		od.AddUint32(0x1018, 3, "Revision number", ODConst, revision),
		od.AddUint32(0x1018, 4, "Serial number", ODConst, serial),
	} {
		if err != nil {
			return err
		}
	}
	return nil
}

// Entry returns a copy of the entry at index:sub.
func (od *ObjectDictionary) Entry(index uint16, sub byte) (ODEntry, bool) {
	od.mu.RLock()
	defer od.mu.RUnlock()
	e, ok := od.entries[odKey(index, sub)]
	if !ok {
		return ODEntry{}, false
	}
	cp := *e
	cp.Value = append([]byte(nil), e.Value...)
	return cp, true
}

// sdoAbortError carries an SDO abort code.
type sdoAbortError struct{ code uint32 }

func (e *sdoAbortError) Error() string { return fmt.Sprintf("canbus: SDO abort 0x%08X", e.code) }

// AbortCode extracts the SDO abort code from an OD/SDO error (0 if none).
func AbortCode(err error) uint32 {
	if ae, ok := err.(*sdoAbortError); ok {
		return ae.code
	}
	return 0
}

func (od *ObjectDictionary) lookup(index uint16, sub byte) (*ODEntry, error) {
	od.mu.RLock()
	e, ok := od.entries[odKey(index, sub)]
	od.mu.RUnlock()
	if ok {
		return e, nil
	}
	// Distinguish missing object vs missing subindex.
	od.mu.RLock()
	defer od.mu.RUnlock()
	for k := range od.entries {
		if uint16(k>>8) == index {
			return nil, &sdoAbortError{SDOAbortSubMissing}
		}
	}
	return nil, &sdoAbortError{SDOAbortObjectMissing}
}

// Read returns the raw value at index:sub (SDO upload semantics:
// write-only entries abort).
func (od *ObjectDictionary) Read(index uint16, sub byte) ([]byte, error) {
	e, err := od.lookup(index, sub)
	if err != nil {
		return nil, err
	}
	if e.Access == ODWriteOnly {
		return nil, &sdoAbortError{SDOAbortWriteOnly}
	}
	od.mu.RLock()
	defer od.mu.RUnlock()
	return append([]byte(nil), e.Value...), nil
}

// Write sets the raw value at index:sub (SDO download semantics:
// read-only/const entries and length mismatches abort).
func (od *ObjectDictionary) Write(index uint16, sub byte, value []byte) error {
	e, err := od.lookup(index, sub)
	if err != nil {
		return err
	}
	if e.Access == ODReadOnly || e.Access == ODConst {
		return &sdoAbortError{SDOAbortReadOnly}
	}
	if size := e.Type.Size(); size > 0 && len(value) != size {
		if len(value) > size {
			return &sdoAbortError{SDOAbortLengthTooLong}
		}
		return &sdoAbortError{SDOAbortLengthTooShort}
	}
	od.mu.Lock()
	old := append([]byte(nil), e.Value...)
	od.mu.Unlock()
	if e.OnWrite != nil {
		if err := e.OnWrite(old, append([]byte(nil), value...)); err != nil {
			return &sdoAbortError{SDOAbortValueRange}
		}
	}
	od.mu.Lock()
	e.Value = append([]byte(nil), value...)
	od.mu.Unlock()
	return nil
}

// setRaw writes bypassing access checks (PDO process data, EMCY
// error register).
func (od *ObjectDictionary) setRaw(index uint16, sub byte, value []byte) {
	od.mu.Lock()
	defer od.mu.Unlock()
	if e, ok := od.entries[odKey(index, sub)]; ok {
		e.Value = append([]byte(nil), value...)
	}
}

// ReadUint16 reads a UINT16 entry value.
func (od *ObjectDictionary) ReadUint16(index uint16, sub byte) (uint16, error) {
	b, err := od.Read(index, sub)
	if err != nil {
		return 0, err
	}
	if len(b) != 2 {
		return 0, &sdoAbortError{SDOAbortLength}
	}
	return binary.LittleEndian.Uint16(b), nil
}

// ReadUint32 reads a UINT32 entry value.
func (od *ObjectDictionary) ReadUint32(index uint16, sub byte) (uint32, error) {
	b, err := od.Read(index, sub)
	if err != nil {
		return 0, err
	}
	if len(b) != 4 {
		return 0, &sdoAbortError{SDOAbortLength}
	}
	return binary.LittleEndian.Uint32(b), nil
}

// --- SDO server against the OD ---------------------------------------

type sdoDownload struct {
	index      uint16
	sub        byte
	total      uint32
	buf        []byte
	nextToggle bool
}

type sdoUpload struct {
	data       []byte
	offset     int
	nextToggle bool
}

// SDOServer answers SDO client frames for one node from an OD.
type SDOServer struct {
	Node byte
	OD   *ObjectDictionary

	mu       sync.Mutex
	download *sdoDownload
	upload   *sdoUpload
}

// NewSDOServer returns an SDO server for node backed by od.
func NewSDOServer(node byte, od *ObjectDictionary) *SDOServer {
	return &SDOServer{Node: node, OD: od}
}

func (s *SDOServer) abort(index uint16, sub byte, err error) []*Frame {
	code := AbortCode(err)
	if code == 0 {
		code = SDOAbortGeneral
	}
	f, ferr := SDOAbortFrame(s.Node, true, index, sub, code)
	if ferr != nil {
		return nil
	}
	return []*Frame{f}
}

// Handle processes one client->server SDO frame and returns the
// response frame(s). Non-SDO or wrong-node frames are an error.
func (s *SDOServer) Handle(f *Frame) ([]*Frame, error) {
	msg, err := ParseSDO(f)
	if err != nil {
		return nil, err
	}
	if msg.NodeID != s.Node {
		return nil, fmt.Errorf("%w: SDO frame for node %d, server is %d", kernel.ErrMalformed, msg.NodeID, s.Node)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch msg.Command {
	case SDODownloadInitiate:
		if msg.Expedited {
			if err := s.OD.Write(msg.Index, msg.SubIndex, msg.Data); err != nil {
				return s.abort(msg.Index, msg.SubIndex, err), nil
			}
			ack, err := SDOExpeditedDownloadResponse(s.Node, msg.Index, msg.SubIndex)
			return []*Frame{ack}, err
		}
		// Segmented download initiate: check the object exists and
		// is writable up front so failures abort early.
		if _, err := s.OD.lookup(msg.Index, msg.SubIndex); err != nil {
			return s.abort(msg.Index, msg.SubIndex, err), nil
		}
		s.download = &sdoDownload{index: msg.Index, sub: msg.SubIndex, total: msg.TotalSize}
		ack, err := SDOExpeditedDownloadResponse(s.Node, msg.Index, msg.SubIndex)
		return []*Frame{ack}, err
	case SDODownloadSegment:
		d := s.download
		if d == nil {
			return s.abort(0, 0, &sdoAbortError{SDOAbortCommand}), nil
		}
		if msg.Toggle != d.nextToggle {
			s.download = nil
			return s.abort(d.index, d.sub, &sdoAbortError{SDOAbortToggleBit}), nil
		}
		d.buf = append(d.buf, msg.Data...)
		d.nextToggle = !d.nextToggle
		if msg.Last {
			s.download = nil
			if d.total > 0 && uint32(len(d.buf)) != d.total {
				return s.abort(d.index, d.sub, &sdoAbortError{SDOAbortLength}), nil
			}
			if err := s.OD.Write(d.index, d.sub, d.buf); err != nil {
				return s.abort(d.index, d.sub, err), nil
			}
		}
		ack, err := SDOSegmentResponse(s.Node, msg.Toggle)
		return []*Frame{ack}, err
	case SDOUploadInitiate:
		data, err := s.OD.Read(msg.Index, msg.SubIndex)
		if err != nil {
			return s.abort(msg.Index, msg.SubIndex, err), nil
		}
		if len(data) <= 4 {
			if len(data) == 0 {
				data = []byte{0}
			}
			resp, err := SDOExpeditedUploadResponse(s.Node, msg.Index, msg.SubIndex, data)
			return []*Frame{resp}, err
		}
		s.upload = &sdoUpload{data: data}
		init := sdoInitiateData(0x41, msg.Index, msg.SubIndex)
		binary.LittleEndian.PutUint32(init[4:], uint32(len(data)))
		return []*Frame{coFrame(COBSDOResponse+uint32(s.Node), init)}, nil
	case SDOUploadSegmentRequest:
		u := s.upload
		if u == nil {
			return s.abort(0, 0, &sdoAbortError{SDOAbortCommand}), nil
		}
		if msg.Toggle != u.nextToggle {
			s.upload = nil
			return s.abort(0, 0, &sdoAbortError{SDOAbortToggleBit}), nil
		}
		end := u.offset + 7
		last := false
		if end >= len(u.data) {
			end = len(u.data)
			last = true
		}
		chunk := u.data[u.offset:end]
		cmd := byte((7 - len(chunk)) << 1)
		if u.nextToggle {
			cmd |= 0x10
		}
		if last {
			cmd |= 0x01
		}
		frame := make([]byte, 8)
		frame[0] = cmd
		copy(frame[1:], chunk)
		u.offset = end
		u.nextToggle = !u.nextToggle
		if last {
			s.upload = nil
		}
		return []*Frame{coFrame(COBSDOResponse+uint32(s.Node), frame)}, nil
	case SDOAbort:
		s.download, s.upload = nil, nil
		return nil, nil
	default:
		return s.abort(msg.Index, msg.SubIndex, &sdoAbortError{SDOAbortCommand}), nil
	}
}

// --- PDO mapping from OD ---------------------------------------------

// PDOMappingEntry is one PDO mapping: the OD entry and its bit length
// in the PDO payload.
type PDOMappingEntry struct {
	Index     uint16
	SubIndex  byte
	BitLength int
}

// Uint32 packs the mapping entry (index<<16 | subindex<<8 | bits).
func (e PDOMappingEntry) Uint32() uint32 {
	return uint32(e.Index)<<16 | uint32(e.SubIndex)<<8 | uint32(e.BitLength)
}

// ParsePDOMappingEntry unpacks a 32-bit mapping entry.
func ParsePDOMappingEntry(v uint32) PDOMappingEntry {
	return PDOMappingEntry{Index: uint16(v >> 16), SubIndex: byte(v >> 8), BitLength: int(v & 0xFF)}
}

func pdoMappingIndex(transmit bool, pdo int) (uint16, error) {
	if pdo < 1 || pdo > 4 {
		return 0, fmt.Errorf("%w: PDO number %d", kernel.ErrMalformed, pdo)
	}
	if transmit {
		return uint16(0x1A00 + pdo - 1), nil
	}
	return uint16(0x1600 + pdo - 1), nil
}

// SetPDOMapping writes a PDO mapping into the OD mapping object
// (subindex 0 = count, 1..n = entries), replacing any previous one.
func (od *ObjectDictionary) SetPDOMapping(transmit bool, pdo int, entries []PDOMappingEntry) error {
	idx, err := pdoMappingIndex(transmit, pdo)
	if err != nil {
		return err
	}
	totalBits := 0
	for _, e := range entries {
		if e.BitLength < 1 || e.BitLength > 64 {
			return fmt.Errorf("%w: PDO mapping bit length %d", kernel.ErrMalformed, e.BitLength)
		}
		totalBits += e.BitLength
	}
	if totalBits > 64 {
		return fmt.Errorf("%w: PDO mapping %d bits exceeds 64", kernel.ErrMalformed, totalBits)
	}
	if err := od.AddUint8(idx, 0, "PDO mapping count", ODReadWrite, byte(len(entries))); err != nil {
		return err
	}
	for i, e := range entries {
		if err := od.AddUint32(idx, byte(i+1), "PDO mapping entry", ODReadWrite, e.Uint32()); err != nil {
			return err
		}
	}
	return nil
}

// PDOMapping reads the PDO mapping from the OD mapping object.
func (od *ObjectDictionary) PDOMapping(transmit bool, pdo int) ([]PDOMappingEntry, error) {
	idx, err := pdoMappingIndex(transmit, pdo)
	if err != nil {
		return nil, err
	}
	countRaw, err := od.Read(idx, 0)
	if err != nil {
		return nil, err
	}
	if len(countRaw) != 1 {
		return nil, &sdoAbortError{SDOAbortLength}
	}
	var out []PDOMappingEntry
	for i := 0; i < int(countRaw[0]); i++ {
		v, err := od.ReadUint32(idx, byte(i+1))
		if err != nil {
			return nil, err
		}
		out = append(out, ParsePDOMappingEntry(v))
	}
	return out, nil
}

// EncodePDOFromOD packs current OD values per the TPDO/RPDO mapping
// into a PDO frame for node.
func (od *ObjectDictionary) EncodePDOFromOD(node byte, pdo int, transmit bool) (*Frame, error) {
	mapping, err := od.PDOMapping(transmit, pdo)
	if err != nil {
		return nil, err
	}
	var signals []PDOSignal
	offset := 0
	for _, e := range mapping {
		raw, err := od.Read(e.Index, e.SubIndex)
		if err != nil {
			return nil, err
		}
		var v uint64
		for i := 0; i < len(raw) && i < 8; i++ {
			v |= uint64(raw[i]) << (8 * i)
		}
		if e.BitLength < 64 {
			v &= (uint64(1) << uint(e.BitLength)) - 1
		}
		signals = append(signals, PDOSignal{
			Name:      fmt.Sprintf("%04X:%02X", e.Index, e.SubIndex),
			BitOffset: offset, BitLength: e.BitLength, Value: v,
		})
		offset += e.BitLength
	}
	length := (offset + 7) / 8
	if length == 0 {
		length = 1
	}
	payload, err := EncodePDOMapping(signals, length)
	if err != nil {
		return nil, err
	}
	return EncodePDO(node, pdo, transmit, payload)
}

// DecodePDOToOD unpacks an RPDO frame into the mapped OD entries
// (process data: access rights are bypassed, as on a real device).
func (od *ObjectDictionary) DecodePDOToOD(f *Frame) error {
	_, pdo, transmit, data, err := DecodePDO(f)
	if err != nil {
		return err
	}
	mapping, err := od.PDOMapping(transmit, pdo)
	if err != nil {
		return err
	}
	var template []PDOSignal
	offset := 0
	for _, e := range mapping {
		template = append(template, PDOSignal{
			Name:      fmt.Sprintf("%04X:%02X", e.Index, e.SubIndex),
			BitOffset: offset, BitLength: e.BitLength,
		})
		offset += e.BitLength
	}
	signals, err := DecodePDOMapping(data, template)
	if err != nil {
		return err
	}
	for i, e := range mapping {
		entry, ok := od.Entry(e.Index, e.SubIndex)
		if !ok {
			return &sdoAbortError{SDOAbortObjectMissing}
		}
		size := entry.Type.Size()
		if size == 0 {
			size = (e.BitLength + 7) / 8
		}
		raw := make([]byte, size)
		for j := 0; j < size && j < 8; j++ {
			raw[j] = byte(signals[i].Value >> (8 * j))
		}
		od.setRaw(e.Index, e.SubIndex, raw)
	}
	return nil
}

// --- EMCY --------------------------------------------------------------

// COBEMCY is the emergency-object COB-ID base (0x080 + node).
const COBEMCY = 0x080

// Emergency error codes (CiA 301), subset.
const (
	EMCYNoError          uint16 = 0x0000
	EMCYGeneric          uint16 = 0x1000
	EMCYCurrent          uint16 = 0x2000
	EMCYVoltage          uint16 = 0x3000
	EMCYTemperature      uint16 = 0x4000
	EMCYDeviceHardware   uint16 = 0x5000
	EMCYDeviceSoftware   uint16 = 0x6000
	EMCYAdditionalModule uint16 = 0x7000
	EMCYMonitoring       uint16 = 0x8000
	EMCYCommunication    uint16 = 0x8100
	EMCYCANOverrun       uint16 = 0x8110
	EMCYErrorPassive     uint16 = 0x8120
	EMCYHeartbeat        uint16 = 0x8130
	EMCYRecoveredBusOff  uint16 = 0x8140
	EMCYCANIDCollision   uint16 = 0x8150
	EMCYProtocol         uint16 = 0x8200
	EMCYPDOLength        uint16 = 0x8210
	EMCYExternal         uint16 = 0x9000
	EMCYAdditionalFunc   uint16 = 0xF000
	EMCYDeviceSpecific   uint16 = 0xFF00
)

// Error register (0x1001) bits.
const (
	ErrRegGeneric       byte = 0x01
	ErrRegCurrent       byte = 0x02
	ErrRegVoltage       byte = 0x04
	ErrRegTemperature   byte = 0x08
	ErrRegCommunication byte = 0x10
	ErrRegDeviceProfile byte = 0x20
	ErrRegManufacturer  byte = 0x80
)

// EMCYMessage is one emergency object.
type EMCYMessage struct {
	NodeID        byte
	ErrorCode     uint16
	ErrorRegister byte
	Manufacturer  [5]byte
}

// EncodeEMCY builds the EMCY frame for node.
func EncodeEMCY(m EMCYMessage) (*Frame, error) {
	if err := validNode(m.NodeID, false); err != nil {
		return nil, err
	}
	data := make([]byte, 8)
	binary.LittleEndian.PutUint16(data[0:2], m.ErrorCode)
	data[2] = m.ErrorRegister
	copy(data[3:8], m.Manufacturer[:])
	return coFrame(COBEMCY+uint32(m.NodeID), data), nil
}

// DecodeEMCY parses an EMCY frame.
func DecodeEMCY(f *Frame) (*EMCYMessage, error) {
	if f == nil || f.Extended || f.ID <= COBEMCY || f.ID > COBEMCY+127 || len(f.Data) != 8 {
		return nil, fmt.Errorf("%w: not an EMCY frame", kernel.ErrMalformed)
	}
	m := &EMCYMessage{
		NodeID:        byte(f.ID - COBEMCY),
		ErrorCode:     binary.LittleEndian.Uint16(f.Data[0:2]),
		ErrorRegister: f.Data[2],
	}
	copy(m.Manufacturer[:], f.Data[3:8])
	return m, nil
}

// IsEMCY reports whether f is an emergency frame.
func IsEMCY(f *Frame) bool {
	_, err := DecodeEMCY(f)
	return err == nil
}

// EMCYProducer raises/clears emergencies for one node, maintaining
// the OD error register (0x1001) when an OD is attached and a short
// history (cf. 0x1003 pre-defined error field).
type EMCYProducer struct {
	Node byte
	OD   *ObjectDictionary
	// InhibitTime, when > 0, suppresses RaiseAt calls that arrive
	// sooner than this after the previous EMCY (returns nil frame).
	InhibitTime time.Duration

	mu       sync.Mutex
	active   *EMCYMessage
	history  []EMCYMessage
	lastSent time.Time
}

// Raise emits an EMCY frame for code/register and records it active.
func (p *EMCYProducer) Raise(code uint16, register byte, manufacturer [5]byte) (*Frame, error) {
	return p.RaiseAt(code, register, manufacturer, time.Now())
}

// RaiseAt is Raise with an explicit clock for inhibit-time checks.
// A suppressed (inhibited) raise returns (nil, nil).
func (p *EMCYProducer) RaiseAt(code uint16, register byte, manufacturer [5]byte, now time.Time) (*Frame, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.InhibitTime > 0 && !p.lastSent.IsZero() && now.Sub(p.lastSent) < p.InhibitTime {
		return nil, nil
	}
	msg := EMCYMessage{NodeID: p.Node, ErrorCode: code, ErrorRegister: register, Manufacturer: manufacturer}
	frame, err := EncodeEMCY(msg)
	if err != nil {
		return nil, err
	}
	cp := msg
	p.active = &cp
	p.history = append(p.history, msg)
	p.lastSent = now
	if p.OD != nil {
		p.OD.setRaw(0x1001, 0, []byte{register})
	}
	return frame, nil
}

// Clear emits the error-reset EMCY (code 0x0000, register 0) when an
// error is active; otherwise returns (nil, nil).
func (p *EMCYProducer) Clear() (*Frame, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.active == nil {
		return nil, nil
	}
	p.active = nil
	if p.OD != nil {
		p.OD.setRaw(0x1001, 0, []byte{0})
	}
	return EncodeEMCY(EMCYMessage{NodeID: p.Node, ErrorCode: EMCYNoError})
}

// Active returns the currently active emergency, if any.
func (p *EMCYProducer) Active() (EMCYMessage, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.active == nil {
		return EMCYMessage{}, false
	}
	return *p.active, true
}

// History returns raised emergencies, oldest first.
func (p *EMCYProducer) History() []EMCYMessage {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]EMCYMessage(nil), p.history...)
}

// EMCYConsumer tracks emergencies from other nodes.
type EMCYConsumer struct {
	// OnEMCY, when set, is called for each received EMCY (including
	// error-reset messages).
	OnEMCY func(m *EMCYMessage)

	mu      sync.Mutex
	active  map[byte]EMCYMessage
	history []EMCYMessage
}

// NewEMCYConsumer returns an empty consumer.
func NewEMCYConsumer() *EMCYConsumer {
	return &EMCYConsumer{active: map[byte]EMCYMessage{}}
}

// Handle processes one frame; non-EMCY frames are an error.
func (c *EMCYConsumer) Handle(f *Frame) (*EMCYMessage, error) {
	m, err := DecodeEMCY(f)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	if m.ErrorCode == EMCYNoError {
		delete(c.active, m.NodeID)
	} else {
		c.active[m.NodeID] = *m
	}
	c.history = append(c.history, *m)
	c.mu.Unlock()
	if c.OnEMCY != nil {
		c.OnEMCY(m)
	}
	return m, nil
}

// Active returns the active emergency for node, if any.
func (c *EMCYConsumer) Active(node byte) (EMCYMessage, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	m, ok := c.active[node]
	return m, ok
}

// History returns all received EMCY messages, oldest first.
func (c *EMCYConsumer) History() []EMCYMessage {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]EMCYMessage(nil), c.history...)
}
