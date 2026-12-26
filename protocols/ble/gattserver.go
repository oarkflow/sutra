package ble

// GATT server attribute database over the ATT codec in ble.go /
// gatt.go: services, characteristics and descriptors with sequential
// handle allocation, read/write (with callbacks), notify/indicate
// with CCCD handling, and discovery (primary services,
// characteristics, descriptors, find-by-type-value, read-by-type).
//
// Honest limits: one connection's state (MTU, CCCD values, pending
// indication) per GATTServer — use one server (sharing a database
// via CloneDatabase) per connection for multi-client use; no
// prepare/execute long writes, signed writes, characteristic
// aggregates or service-changed indications; permissions are the
// characteristic property bits only (no encryption/authentication
// requirements — pairing is the SMP layer's job).

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sync"

	"github.com/oarkflow/sutra/kernel"
)

// UUIDCCCD is the Client Characteristic Configuration descriptor.
const UUIDCCCD uint16 = 0x2902

// CCCD bits.
const (
	CCCDNotify   uint16 = 0x0001
	CCCDIndicate uint16 = 0x0002
)

type gattAttribute struct {
	handle     uint16
	uuid       []byte // wire order, 2 or 16 bytes
	value      []byte
	props      byte // characteristic value attributes: property bits
	isCharVal  bool
	cccdFor    uint16 // if != 0, this is the CCCD of that value handle
	onRead     func() ([]byte, error)
	onWrite    func([]byte) error
	serviceEnd uint16 // service declarations: last handle of service
}

// GATTServer is an attribute database plus one connection's state.
// Safe for concurrent use.
type GATTServer struct {
	mu        sync.Mutex
	attrs     []*gattAttribute
	byHandle  map[uint16]*gattAttribute
	nextH     uint16
	mtu       uint16
	cccd      map[uint16]uint16 // value handle -> CCCD bits
	pendingIn bool              // indication awaiting confirmation
}

// NewGATTServer returns an empty database (handles start at 0x0001).
func NewGATTServer() *GATTServer {
	return &GATTServer{
		byHandle: map[uint16]*gattAttribute{},
		nextH:    1,
		mtu:      DefaultMTU,
		cccd:     map[uint16]uint16{},
	}
}

// CloneDatabase returns a new server sharing this database's
// attribute definitions and values but with fresh connection state
// (MTU/CCCD). Values are shared, so writes are visible to both.
func (s *GATTServer) CloneDatabase() *GATTServer {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := NewGATTServer()
	c.attrs = s.attrs
	c.byHandle = s.byHandle
	c.nextH = s.nextH
	return c
}

func (s *GATTServer) allocLocked(uuid, value []byte) (*gattAttribute, error) {
	if len(uuid) != 2 && len(uuid) != 16 {
		return nil, fmt.Errorf("%w: UUID %d bytes, want 2 or 16", kernel.ErrMalformed, len(uuid))
	}
	if len(value) > MaxAttributeValue {
		return nil, fmt.Errorf("%w: attribute value %d bytes", kernel.ErrTooLarge, len(value))
	}
	if s.nextH == 0 {
		return nil, fmt.Errorf("%w: attribute handle space exhausted", kernel.ErrTooLarge)
	}
	a := &gattAttribute{handle: s.nextH, uuid: append([]byte(nil), uuid...), value: append([]byte(nil), value...)}
	s.nextH++
	s.attrs = append(s.attrs, a)
	s.byHandle[a.handle] = a
	return a, nil
}

// AddService adds a primary (or secondary) service declaration and
// returns its handle. Characteristics added afterwards belong to it
// until the next service.
func (s *GATTServer) AddService(uuid []byte, primary bool) (uint16, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	decl := UUIDPrimaryService
	if !primary {
		decl = UUIDSecondaryService
	}
	a, err := s.allocLocked(UUID16(decl), uuid)
	if err != nil {
		return 0, err
	}
	return a.handle, nil
}

// CharacteristicDef defines one characteristic.
type CharacteristicDef struct {
	UUID       []byte // wire order, 2 or 16 bytes
	Properties byte   // Prop* bits
	Value      []byte
	OnRead     func() ([]byte, error) // optional; overrides Value on read
	OnWrite    func([]byte) error     // optional; called after Value update
}

// AddCharacteristic adds a characteristic declaration + value (plus
// an auto CCCD descriptor when notify/indicate is in Properties)
// and returns the value handle.
func (s *GATTServer) AddCharacteristic(def CharacteristicDef) (uint16, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(def.UUID) != 2 && len(def.UUID) != 16 {
		return 0, fmt.Errorf("%w: characteristic UUID %d bytes", kernel.ErrMalformed, len(def.UUID))
	}
	decl, err := s.allocLocked(UUID16(UUIDCharacteristic), nil)
	if err != nil {
		return 0, err
	}
	val, err := s.allocLocked(def.UUID, def.Value)
	if err != nil {
		return 0, err
	}
	val.props = def.Properties
	val.isCharVal = true
	val.onRead = def.OnRead
	val.onWrite = def.OnWrite
	declValue := []byte{def.Properties, byte(val.handle), byte(val.handle >> 8)}
	declValue = append(declValue, def.UUID...)
	decl.value = declValue
	if def.Properties&(PropNotify|PropIndicate) != 0 {
		cccd, err := s.allocLocked(UUID16(UUIDCCCD), []byte{0, 0})
		if err != nil {
			return 0, err
		}
		cccd.cccdFor = val.handle
	}
	return val.handle, nil
}

// AddDescriptor adds a descriptor attribute and returns its handle.
func (s *GATTServer) AddDescriptor(uuid, value []byte) (uint16, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.allocLocked(uuid, value)
	if err != nil {
		return 0, err
	}
	return a.handle, nil
}

// SetValue updates a characteristic value (server-side). It does not
// send a notification; call Notify/Indicate explicitly.
func (s *GATTServer) SetValue(handle uint16, value []byte) error {
	if len(value) > MaxAttributeValue {
		return fmt.Errorf("%w: attribute value %d bytes", kernel.ErrTooLarge, len(value))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.byHandle[handle]
	if !ok {
		return fmt.Errorf("%w: unknown handle %#04x", kernel.ErrMalformed, handle)
	}
	a.value = append([]byte(nil), value...)
	return nil
}

// Value returns a copy of an attribute's current value.
func (s *GATTServer) Value(handle uint16) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.byHandle[handle]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), a.value...), true
}

// MTU returns the connection's negotiated MTU.
func (s *GATTServer) MTU() uint16 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.mtu
}

// CCCDValue returns the CCCD bits for a characteristic value handle.
func (s *GATTServer) CCCDValue(valueHandle uint16) uint16 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cccd[valueHandle]
}

func (s *GATTServer) serviceRangeLocked(decl *gattAttribute) (start, end uint16) {
	start = decl.handle
	end = 0xFFFF
	for _, a := range s.attrs {
		if a.handle > decl.handle && (bytes.Equal(a.uuid, UUID16(UUIDPrimaryService)) || bytes.Equal(a.uuid, UUID16(UUIDSecondaryService))) {
			end = a.handle - 1
			break
		}
	}
	if len(s.attrs) > 0 && end == 0xFFFF {
		end = s.attrs[len(s.attrs)-1].handle
	}
	return start, end
}

// Services lists primary services (discovery by database walk).
func (s *GATTServer) Services() []PrimaryService {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []PrimaryService
	for _, a := range s.attrs {
		if bytes.Equal(a.uuid, UUID16(UUIDPrimaryService)) {
			_, end := s.serviceRangeLocked(a)
			out = append(out, PrimaryService{Handle: a.handle, EndHandle: end, UUID: append([]byte(nil), a.value...)})
		}
	}
	return out
}

// FindByUUID returns handles of attributes with the given type UUID.
func (s *GATTServer) FindByUUID(uuid []byte) []uint16 {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []uint16
	for _, a := range s.attrs {
		if bytes.Equal(a.uuid, uuid) {
			out = append(out, a.handle)
		}
	}
	return out
}

// Characteristics lists characteristic declarations in a handle
// range (discovery by type 0x2803).
func (s *GATTServer) Characteristics(start, end uint16) []Characteristic {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Characteristic
	for _, a := range s.attrs {
		if a.handle < start || a.handle > end {
			continue
		}
		if bytes.Equal(a.uuid, UUID16(UUIDCharacteristic)) && len(a.value) >= 5 {
			out = append(out, Characteristic{
				Handle: a.handle, Properties: a.value[0],
				ValueHandle: binary.LittleEndian.Uint16(a.value[1:]),
				UUID:        append([]byte(nil), a.value[3:]...),
			})
		}
	}
	return out
}

func errPDU(req *PDU, handle uint16, code byte) *PDU {
	return ErrorResponse(req.Opcode, handle, code)
}

// HandleRequest processes one ATT request PDU (wire bytes) and
// returns the response PDU bytes, or nil when the request has no
// response (write command, confirmation). Malformed PDUs are errors.
func (s *GATTServer) HandleRequest(raw []byte) ([]byte, error) {
	req, err := DecodePDU(raw)
	if err != nil {
		return nil, err
	}
	resp, err := s.handlePDU(req)
	if err != nil || resp == nil {
		return nil, err
	}
	return EncodePDU(resp)
}

func (s *GATTServer) handlePDU(req *PDU) (*PDU, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch req.Opcode {
	case OpExchangeMTURequest:
		mtu, err := NegotiatedMTU(MaxMTU, req.MTU)
		if err != nil {
			return errPDU(req, 0, ErrInvalidPDU), nil
		}
		s.mtu = mtu
		return ExchangeMTUResponse(MaxMTU), nil
	case OpReadRequest, OpReadBlobRequest:
		a, ok := s.byHandle[req.Handle]
		if !ok {
			return errPDU(req, req.Handle, ErrInvalidHandle), nil
		}
		value, code := s.readValueLocked(a)
		if code != 0 {
			return errPDU(req, req.Handle, code), nil
		}
		offset := 0
		if req.Opcode == OpReadBlobRequest {
			offset = int(req.Offset)
			if offset > len(value) {
				return errPDU(req, req.Handle, ErrInvalidOffset), nil
			}
		}
		value = value[offset:]
		if max := int(s.mtu) - 1; len(value) > max {
			value = value[:max]
		}
		op := byte(OpReadResponse)
		if req.Opcode == OpReadBlobRequest {
			op = OpReadBlobResponse
		}
		return &PDU{Opcode: op, Value: append([]byte(nil), value...)}, nil
	case OpWriteRequest, OpWriteCommand:
		code := s.writeValueLocked(req)
		if req.Opcode == OpWriteCommand {
			return nil, nil // commands never get a response, even on error
		}
		if code != 0 {
			return errPDU(req, req.Handle, code), nil
		}
		return WriteResponse(), nil
	case OpConfirmation:
		s.pendingIn = false
		return nil, nil
	case OpFindInformationRequest:
		var entries []DiscoveryEntry
		for _, a := range s.attrs {
			if a.handle >= req.StartHandle && a.handle <= req.EndHandle {
				entries = append(entries, DiscoveryEntry{Handle: a.handle, UUID: a.uuid})
			}
		}
		return s.discoveryResponseLocked(req, entries, func(e DiscoveryEntry) int { return 2 + len(e.UUID) })
	case OpFindByTypeValueRequest:
		var entries []DiscoveryEntry
		for _, a := range s.attrs {
			if a.handle >= req.StartHandle && a.handle <= req.EndHandle &&
				bytes.Equal(a.uuid, req.UUID) && bytes.Equal(a.value, req.Value) {
				_, end := s.serviceRangeLocked(a)
				if !bytes.Equal(a.uuid, UUID16(UUIDPrimaryService)) && !bytes.Equal(a.uuid, UUID16(UUIDSecondaryService)) {
					end = a.handle
				}
				entries = append(entries, DiscoveryEntry{Handle: a.handle, EndHandle: end})
			}
		}
		return s.discoveryResponseLocked(req, entries, func(e DiscoveryEntry) int { return 4 })
	case OpReadByTypeRequest:
		var entries []DiscoveryEntry
		for _, a := range s.attrs {
			if a.handle >= req.StartHandle && a.handle <= req.EndHandle && bytes.Equal(a.uuid, req.UUID) {
				value, code := s.readValueLocked(a)
				if code != 0 {
					continue
				}
				entries = append(entries, DiscoveryEntry{Handle: a.handle, Value: value})
			}
		}
		return s.discoveryResponseLocked(req, entries, func(e DiscoveryEntry) int { return 2 + len(e.Value) })
	case OpReadByGroupTypeRequest:
		if !bytes.Equal(req.UUID, UUID16(UUIDPrimaryService)) && !bytes.Equal(req.UUID, UUID16(UUIDSecondaryService)) {
			return errPDU(req, req.StartHandle, ErrAttributeNotFound), nil
		}
		var entries []DiscoveryEntry
		for _, a := range s.attrs {
			if a.handle >= req.StartHandle && a.handle <= req.EndHandle && bytes.Equal(a.uuid, req.UUID) {
				_, end := s.serviceRangeLocked(a)
				entries = append(entries, DiscoveryEntry{Handle: a.handle, EndHandle: end, Value: a.value})
			}
		}
		return s.discoveryResponseLocked(req, entries, func(e DiscoveryEntry) int { return 4 + len(e.Value) })
	default:
		return errPDU(req, req.Handle, ErrRequestNotSupported), nil
	}
}

// discoveryResponseLocked packs entries of one fixed size into an
// MTU-bounded response, per ATT discovery rules: the first entry
// fixes the entry length; later entries of a different length end
// the response (client resumes from the next handle).
func (s *GATTServer) discoveryResponseLocked(req *PDU, entries []DiscoveryEntry, entryLen func(DiscoveryEntry) int) (*PDU, error) {
	if len(entries) == 0 {
		return errPDU(req, req.StartHandle, ErrAttributeNotFound), nil
	}
	respOp := map[byte]byte{
		OpFindInformationRequest: OpFindInformationResponse,
		OpFindByTypeValueRequest: OpFindByTypeValueResponse,
		OpReadByTypeRequest:      OpReadByTypeResponse,
		OpReadByGroupTypeRequest: OpReadByGroupTypeResponse,
	}[req.Opcode]
	want := entryLen(entries[0])
	budget := int(s.mtu) - 1
	if req.Opcode == OpReadByTypeRequest || req.Opcode == OpReadByGroupTypeRequest || req.Opcode == OpFindInformationRequest {
		budget-- // entry-length / format byte
	}
	var out []DiscoveryEntry
	used := 0
	for _, e := range entries {
		if entryLen(e) != want {
			break
		}
		if used+want > budget && len(out) > 0 {
			break
		}
		out = append(out, e)
		used += want
	}
	return &PDU{Opcode: respOp, Entries: out}, nil
}

func (s *GATTServer) readValueLocked(a *gattAttribute) ([]byte, byte) {
	if a.cccdFor != 0 {
		v := s.cccd[a.cccdFor]
		return []byte{byte(v), byte(v >> 8)}, 0
	}
	if a.isCharVal && a.props&PropRead == 0 {
		return nil, ErrReadNotPermitted
	}
	if a.onRead != nil {
		v, err := a.onRead()
		if err != nil {
			return nil, ErrUnlikely
		}
		return v, 0
	}
	return a.value, 0
}

func (s *GATTServer) writeValueLocked(req *PDU) byte {
	a, ok := s.byHandle[req.Handle]
	if !ok {
		return ErrInvalidHandle
	}
	if a.cccdFor != 0 {
		if len(req.Value) != 2 {
			return ErrInvalidValueLength
		}
		bits := binary.LittleEndian.Uint16(req.Value)
		val := s.byHandle[a.cccdFor]
		if bits&CCCDNotify != 0 && val.props&PropNotify == 0 {
			return ErrUnlikely
		}
		if bits&CCCDIndicate != 0 && val.props&PropIndicate == 0 {
			return ErrUnlikely
		}
		if bits&^(CCCDNotify|CCCDIndicate) != 0 {
			return ErrUnlikely
		}
		s.cccd[a.cccdFor] = bits
		a.value = append([]byte(nil), req.Value...)
		return 0
	}
	if a.isCharVal {
		want := byte(PropWrite)
		if req.Opcode == OpWriteCommand {
			want = PropWriteWithoutResp
		}
		if a.props&want == 0 {
			return ErrWriteNotPermitted
		}
	}
	if len(req.Value) > MaxAttributeValue {
		return ErrInvalidValueLength
	}
	a.value = append([]byte(nil), req.Value...)
	if a.onWrite != nil {
		if err := a.onWrite(append([]byte(nil), req.Value...)); err != nil {
			return ErrUnlikely
		}
	}
	return 0
}

// Notify builds a Handle Value Notification PDU for a characteristic
// if the client enabled notifications via CCCD. The value is
// truncated to MTU-3. Returns (nil, nil) when not enabled.
func (s *GATTServer) Notify(valueHandle uint16) ([]byte, error) {
	return s.notifyOrIndicate(valueHandle, false)
}

// Indicate builds a Handle Value Indication PDU if enabled via CCCD
// and no previous indication is unconfirmed. The client must reply
// with a Confirmation (handled in HandleRequest) before the next
// indication. Returns (nil, nil) when not enabled or still pending.
func (s *GATTServer) Indicate(valueHandle uint16) ([]byte, error) {
	return s.notifyOrIndicate(valueHandle, true)
}

func (s *GATTServer) notifyOrIndicate(valueHandle uint16, indicate bool) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.byHandle[valueHandle]
	if !ok || !a.isCharVal {
		return nil, fmt.Errorf("%w: handle %#04x is not a characteristic value", kernel.ErrMalformed, valueHandle)
	}
	bits := s.cccd[valueHandle]
	if indicate {
		if a.props&PropIndicate == 0 || bits&CCCDIndicate == 0 || s.pendingIn {
			return nil, nil
		}
	} else if a.props&PropNotify == 0 || bits&CCCDNotify == 0 {
		return nil, nil
	}
	value, code := s.readValueLocked(a)
	if code != 0 {
		return nil, fmt.Errorf("%w: characteristic read failed %#02x", kernel.ErrMalformed, code)
	}
	if max := int(s.mtu) - 3; len(value) > max {
		value = value[:max]
	}
	op := byte(OpNotification)
	if indicate {
		op = OpIndication
		s.pendingIn = true
	}
	return EncodePDU(&PDU{Opcode: op, Handle: valueHandle, Value: append([]byte(nil), value...)})
}
