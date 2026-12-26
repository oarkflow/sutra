package ble

// Bonding storage subset (Bluetooth Core Spec Vol 3 Part H §2.4,
// Part C §9.4): LTK/IRK/CSRK persistence behind an interface, with
// in-memory and JSON-file implementations, plus resolvable private
// address (RPA) resolution against stored IRKs.
//
// Honest limits: the file store is plain JSON (0600 permissions,
// atomic replace) — no encryption at rest; key material handling
// beyond storage (e.g. LTK diversifiers, CSRK sign counters) is
// the caller's.

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// Bond is one bonded peer's stored key material. Address is the
// 6-octet identity address in display order (most significant
// octet first); keys are 16 octets in display order.
type Bond struct {
	PeerAddressType   byte
	PeerAddress       [6]byte
	LTK               []byte // 16, may be nil
	IRK               []byte // 16, may be nil
	CSRK              []byte // 16, may be nil
	EDIV              uint16 // legacy LTK diversifier
	Rand              []byte // 8, legacy LTK random
	KeySize           byte   // negotiated encryption key size
	Authenticated     bool   // MITM-protected pairing
	SecureConnections bool
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

func (b Bond) clone() Bond {
	b.LTK = append([]byte(nil), b.LTK...)
	b.IRK = append([]byte(nil), b.IRK...)
	b.CSRK = append([]byte(nil), b.CSRK...)
	b.Rand = append([]byte(nil), b.Rand...)
	return b
}

func bondKey(addrType byte, addr [6]byte) string {
	return fmt.Sprintf("%d/%x", addrType, addr)
}

// BondingStore persists bonds keyed by peer identity address.
type BondingStore interface {
	Save(bond Bond) error
	Load(addrType byte, addr [6]byte) (Bond, bool, error)
	Delete(addrType byte, addr [6]byte) error
	List() ([]Bond, error)
}

// MemoryBondingStore is a concurrency-safe in-memory BondingStore.
type MemoryBondingStore struct {
	mu    sync.Mutex
	bonds map[string]Bond
}

// NewMemoryBondingStore returns an empty store.
func NewMemoryBondingStore() *MemoryBondingStore {
	return &MemoryBondingStore{bonds: map[string]Bond{}}
}

func (s *MemoryBondingStore) Save(bond Bond) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := bondKey(bond.PeerAddressType, bond.PeerAddress)
	now := time.Now()
	if existing, ok := s.bonds[key]; ok {
		bond.CreatedAt = existing.CreatedAt
	} else if bond.CreatedAt.IsZero() {
		bond.CreatedAt = now
	}
	bond.UpdatedAt = now
	s.bonds[key] = bond.clone()
	return nil
}

func (s *MemoryBondingStore) Load(addrType byte, addr [6]byte) (Bond, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	bond, ok := s.bonds[bondKey(addrType, addr)]
	return bond.clone(), ok, nil
}

func (s *MemoryBondingStore) Delete(addrType byte, addr [6]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.bonds, bondKey(addrType, addr))
	return nil
}

func (s *MemoryBondingStore) List() ([]Bond, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Bond, 0, len(s.bonds))
	for _, bond := range s.bonds {
		out = append(out, bond.clone())
	}
	sort.Slice(out, func(i, j int) bool {
		return bondKey(out[i].PeerAddressType, out[i].PeerAddress) <
			bondKey(out[j].PeerAddressType, out[j].PeerAddress)
	})
	return out, nil
}

// FileBondingStore persists bonds as JSON in a single file,
// rewritten atomically (temp file + rename, 0600) on each Save /
// Delete.
type FileBondingStore struct {
	mu   sync.Mutex
	path string
}

// NewFileBondingStore returns a store backed by path. The file is
// created on first Save; a missing file reads as empty.
func NewFileBondingStore(path string) *FileBondingStore {
	return &FileBondingStore{path: path}
}

type bondJSON struct {
	PeerAddressType   byte      `json:"peer_address_type"`
	PeerAddress       string    `json:"peer_address"` // hex, display order
	LTK               string    `json:"ltk,omitempty"`
	IRK               string    `json:"irk,omitempty"`
	CSRK              string    `json:"csrk,omitempty"`
	EDIV              uint16    `json:"ediv,omitempty"`
	Rand              string    `json:"rand,omitempty"`
	KeySize           byte      `json:"key_size,omitempty"`
	Authenticated     bool      `json:"authenticated,omitempty"`
	SecureConnections bool      `json:"secure_connections,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

func bondToJSON(b Bond) bondJSON {
	return bondJSON{
		PeerAddressType: b.PeerAddressType,
		PeerAddress:     hex.EncodeToString(b.PeerAddress[:]),
		LTK:             hex.EncodeToString(b.LTK),
		IRK:             hex.EncodeToString(b.IRK),
		CSRK:            hex.EncodeToString(b.CSRK),
		EDIV:            b.EDIV,
		Rand:            hex.EncodeToString(b.Rand),
		KeySize:         b.KeySize, Authenticated: b.Authenticated,
		SecureConnections: b.SecureConnections,
		CreatedAt:         b.CreatedAt, UpdatedAt: b.UpdatedAt,
	}
}

func bondFromJSON(j bondJSON) (Bond, error) {
	addr, err := hex.DecodeString(j.PeerAddress)
	if err != nil || len(addr) != 6 {
		return Bond{}, fmt.Errorf("%w: stored bond address %q", kernel.ErrMalformed, j.PeerAddress)
	}
	decode := func(s string) ([]byte, error) {
		if s == "" {
			return nil, nil
		}
		return hex.DecodeString(s)
	}
	b := Bond{PeerAddressType: j.PeerAddressType, EDIV: j.EDIV, KeySize: j.KeySize,
		Authenticated: j.Authenticated, SecureConnections: j.SecureConnections,
		CreatedAt: j.CreatedAt, UpdatedAt: j.UpdatedAt}
	copy(b.PeerAddress[:], addr)
	if b.LTK, err = decode(j.LTK); err != nil {
		return Bond{}, err
	}
	if b.IRK, err = decode(j.IRK); err != nil {
		return Bond{}, err
	}
	if b.CSRK, err = decode(j.CSRK); err != nil {
		return Bond{}, err
	}
	if b.Rand, err = decode(j.Rand); err != nil {
		return Bond{}, err
	}
	return b, nil
}

func (s *FileBondingStore) loadAll() (map[string]Bond, error) {
	data, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return map[string]Bond{}, nil
	}
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return map[string]Bond{}, nil
	}
	var raw []bondJSON
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("ble: parse bonding store %s: %w", s.path, err)
	}
	out := map[string]Bond{}
	for _, j := range raw {
		bond, err := bondFromJSON(j)
		if err != nil {
			return nil, err
		}
		out[bondKey(bond.PeerAddressType, bond.PeerAddress)] = bond
	}
	return out, nil
}

func (s *FileBondingStore) storeAll(bonds map[string]Bond) error {
	raw := make([]bondJSON, 0, len(bonds))
	for _, bond := range bonds {
		raw = append(raw, bondToJSON(bond))
	}
	sort.Slice(raw, func(i, j int) bool { return raw[i].PeerAddress < raw[j].PeerAddress })
	data, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, ".bonds-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, s.path)
}

func (s *FileBondingStore) Save(bond Bond) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	bonds, err := s.loadAll()
	if err != nil {
		return err
	}
	key := bondKey(bond.PeerAddressType, bond.PeerAddress)
	now := time.Now()
	if existing, ok := bonds[key]; ok {
		bond.CreatedAt = existing.CreatedAt
	} else if bond.CreatedAt.IsZero() {
		bond.CreatedAt = now
	}
	bond.UpdatedAt = now
	bonds[key] = bond.clone()
	return s.storeAll(bonds)
}

func (s *FileBondingStore) Load(addrType byte, addr [6]byte) (Bond, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	bonds, err := s.loadAll()
	if err != nil {
		return Bond{}, false, err
	}
	bond, ok := bonds[bondKey(addrType, addr)]
	return bond.clone(), ok, nil
}

func (s *FileBondingStore) Delete(addrType byte, addr [6]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	bonds, err := s.loadAll()
	if err != nil {
		return err
	}
	delete(bonds, bondKey(addrType, addr))
	return s.storeAll(bonds)
}

func (s *FileBondingStore) List() ([]Bond, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	bonds, err := s.loadAll()
	if err != nil {
		return nil, err
	}
	out := make([]Bond, 0, len(bonds))
	for _, bond := range bonds {
		out = append(out, bond.clone())
	}
	sort.Slice(out, func(i, j int) bool {
		return bondKey(out[i].PeerAddressType, out[i].PeerAddress) <
			bondKey(out[j].PeerAddressType, out[j].PeerAddress)
	})
	return out, nil
}

// IsResolvablePrivateAddress reports whether addr (display order)
// is an RPA: the two most significant bits of the most significant
// octet are 01.
func IsResolvablePrivateAddress(addr [6]byte) bool {
	return addr[0]&0xC0 == 0x40
}

// ResolveResolvablePrivateAddress finds the bond whose IRK
// resolves rpa: hash = ah(IRK, prand) where prand is the most
// significant 3 octets and hash the least significant 3.
func ResolveResolvablePrivateAddress(store BondingStore, rpa [6]byte) (Bond, bool, error) {
	if !IsResolvablePrivateAddress(rpa) {
		return Bond{}, false, nil
	}
	bonds, err := store.List()
	if err != nil {
		return Bond{}, false, err
	}
	for _, bond := range bonds {
		if len(bond.IRK) != 16 {
			continue
		}
		hash, err := RandomAddressHashAH(bond.IRK, rpa[:3])
		if err != nil {
			return Bond{}, false, err
		}
		if len(hash) == 3 && hash[0] == rpa[3] && hash[1] == rpa[4] && hash[2] == rpa[5] {
			return bond, true, nil
		}
	}
	return Bond{}, false, nil
}

// GenerateResolvablePrivateAddress builds an RPA from an IRK and a
// 3-octet prand (top two bits forced to 01).
func GenerateResolvablePrivateAddress(irk, prand []byte) ([6]byte, error) {
	var addr [6]byte
	if len(prand) != 3 {
		return addr, fmt.Errorf("%w: prand %d bytes, want 3", kernel.ErrMalformed, len(prand))
	}
	p := append([]byte(nil), prand...)
	p[0] = p[0]&0x3F | 0x40
	hash, err := RandomAddressHashAH(irk, p)
	if err != nil {
		return addr, err
	}
	copy(addr[:3], p)
	copy(addr[3:], hash)
	return addr, nil
}
