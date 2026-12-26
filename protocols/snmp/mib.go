package snmp

import (
	"bytes"
	"crypto/rand"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// In-memory MIB + vacm/usm MIB tables + RFC 3414 keyChange.
//
// MIB is a sorted OID -> value table answering GET / GETNEXT /
// GETBULK / SET (Answer). V3Engine.MIB plugs it into the agent path:
// when set, those PDUs are answered from the MIB instead of the
// kernel handler (traps/informs still go to the handler).
// (*V3Engine).BuildMIB snapshots the configured VACM into the
// vacmContextTable / vacmSecurityToGroupTable / vacmAccessTable /
// vacmViewTreeFamilyTable objects (RFC 3415 §5) and the USM users
// into usmUserTable (RFC 3414 §5), with the usmUserAuthKeyChange /
// usmUserPrivKeyChange columns writable via SET.
//
// Honest limits: the MIB is a snapshot — changing VACM/Users after
// BuildMIB does not update rows (rebuild it); vacm rows are read-only
// (SET returns notWritable; there is no RowStatus create/destroy, no
// storage-type persistence); index encoding follows the usual
// length-prefixed string / OID conventions but a manager that walks
// with GETNEXT is the intended consumer; keyChange SETs update the
// in-memory V3User only.

const (
	OIDVacmContextTable          = "1.3.6.1.6.3.16.1.1"
	OIDVacmSecurityToGroupTable  = "1.3.6.1.6.3.16.1.2"
	OIDVacmAccessTable           = "1.3.6.1.6.3.16.1.3"
	OIDVacmViewTreeFamilyTable   = "1.3.6.1.6.3.16.1.5"
	OIDUsmUserTable              = "1.3.6.1.6.3.15.1.2"
	OIDUsmUserAuthProtocolMD5    = "1.3.6.1.6.3.10.1.1.2"
	OIDUsmUserAuthProtocolSHA    = "1.3.6.1.6.3.10.1.1.3"
	OIDUsmUserPrivProtocolDES    = "1.3.6.1.6.3.10.1.2.2"
	OIDUsmUserPrivProtocolAES128 = "1.3.6.1.6.3.10.1.2.4"
	OIDUsmNoAuthProtocol         = "1.3.6.1.6.3.10.1.1.1"
	OIDUsmNoPrivProtocol         = "1.3.6.1.6.3.10.1.2.1"
)

// SNMP error-status values used by MIB.Answer.
const (
	ErrStatusNoError      = 0
	ErrStatusTooBig       = 1
	ErrStatusNoSuchName   = 2
	ErrStatusBadValue     = 3
	ErrStatusReadOnly     = 4
	ErrStatusGenErr       = 5
	ErrStatusNoAccess     = 6
	ErrStatusNotWritable  = 17
	ErrStatusInconsistent = 12
)

type mibEntry struct {
	vb    VarBind
	onSet func(vb VarBind) error // nil = read-only
}

// MIB is a concurrency-safe in-memory MIB table.
type MIB struct {
	mu      sync.Mutex
	entries map[string]*mibEntry
	// Fallback, if set, is consulted on a GET miss (exact OID) and
	// may supply a value; returning false yields noSuchInstance.
	Fallback func(oid string) (VarBind, bool)
}

// NewMIB creates an empty MIB.
func NewMIB() *MIB { return &MIB{entries: map[string]*mibEntry{}} }

// SetEntry inserts or replaces one object. onSet (may be nil for
// read-only) is called on SET with the requested varbind; an error
// return maps to genErr. The stored value is not changed by a SET
// unless onSet calls SetEntry itself (keyChange columns read back
// as zero-length, per RFC 3414).
func (m *MIB) SetEntry(vb VarBind, onSet func(VarBind) error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.entries == nil {
		m.entries = map[string]*mibEntry{}
	}
	m.entries[vb.OID] = &mibEntry{vb: vb, onSet: onSet}
}

// Get returns the exact-OID entry, if present.
func (m *MIB) Get(oid string) (VarBind, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e, ok := m.entries[oid]; ok {
		return e.vb, true
	}
	return VarBind{}, false
}

func compareOID(a, b string) int {
	aa, _ := parseOIDArcs(a)
	bb, _ := parseOIDArcs(b)
	for i := 0; i < len(aa) && i < len(bb); i++ {
		if aa[i] != bb[i] {
			if aa[i] < bb[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(aa) < len(bb):
		return -1
	case len(aa) > len(bb):
		return 1
	}
	return 0
}

func (m *MIB) sortedOIDsLocked() []string {
	oids := make([]string, 0, len(m.entries))
	for oid := range m.entries {
		oids = append(oids, oid)
	}
	sort.Slice(oids, func(i, j int) bool { return compareOID(oids[i], oids[j]) < 0 })
	return oids
}

// Next returns the entry with the smallest OID strictly greater than
// oid (GETNEXT semantics), or false at end of MIB view.
func (m *MIB) Next(oid string) (VarBind, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, cand := range m.sortedOIDsLocked() {
		if compareOID(cand, oid) > 0 {
			return m.entries[cand].vb, true
		}
	}
	return VarBind{}, false
}

// Answer answers one Get/GetNext/GetBulk/Set PDU from the MIB,
// returning response varbinds and errorStatus/errorIndex (1-based).
// For GetBulk, nonRepeaters/maxRepetitions come from the request's
// error-status/error-index fields.
func (m *MIB) Answer(pduType byte, nonRepeaters, maxRepetitions int64, vbs []VarBind) ([]VarBind, int64, int64) {
	switch pduType {
	case GetRequest:
		out := make([]VarBind, len(vbs))
		for i, vb := range vbs {
			if got, ok := m.Get(vb.OID); ok {
				out[i] = got
			} else if m.Fallback != nil {
				if got, ok := m.Fallback(vb.OID); ok {
					out[i] = got
					continue
				}
				out[i] = VarBind{OID: vb.OID, Tag: TagNoSuchInstance}
			} else {
				out[i] = VarBind{OID: vb.OID, Tag: TagNoSuchInstance}
			}
		}
		return out, ErrStatusNoError, 0
	case GetNextRequest:
		out := make([]VarBind, len(vbs))
		for i, vb := range vbs {
			if got, ok := m.Next(vb.OID); ok {
				out[i] = got
			} else {
				out[i] = VarBind{OID: vb.OID, Tag: TagEndOfMIBView}
			}
		}
		return out, ErrStatusNoError, 0
	case GetBulkRequest:
		if nonRepeaters < 0 {
			nonRepeaters = 0
		}
		if maxRepetitions < 0 {
			maxRepetitions = 0
		}
		if maxRepetitions > 100 {
			maxRepetitions = 100 // subset cap, documented
		}
		nr := int(nonRepeaters)
		if nr > len(vbs) {
			nr = len(vbs)
		}
		var out []VarBind
		for i := 0; i < nr; i++ {
			if got, ok := m.Next(vbs[i].OID); ok {
				out = append(out, got)
			} else {
				out = append(out, VarBind{OID: vbs[i].OID, Tag: TagEndOfMIBView})
			}
		}
		rep := vbs[nr:]
		cur := make([]string, len(rep))
		for i, vb := range rep {
			cur[i] = vb.OID
		}
		for r := int64(0); r < maxRepetitions && len(rep) > 0; r++ {
			for i := range rep {
				if got, ok := m.Next(cur[i]); ok {
					out = append(out, got)
					cur[i] = got.OID
				} else {
					out = append(out, VarBind{OID: cur[i], Tag: TagEndOfMIBView})
				}
			}
		}
		return out, ErrStatusNoError, 0
	case SetRequest:
		// Validate all first (all-or-nothing like a real agent).
		m.mu.Lock()
		for i, vb := range vbs {
			e, ok := m.entries[vb.OID]
			if !ok {
				m.mu.Unlock()
				return vbs, ErrStatusNoAccess, int64(i + 1)
			}
			if e.onSet == nil {
				m.mu.Unlock()
				return vbs, ErrStatusNotWritable, int64(i + 1)
			}
		}
		sets := make([]func(VarBind) error, len(vbs))
		for i, vb := range vbs {
			sets[i] = m.entries[vb.OID].onSet
		}
		m.mu.Unlock()
		for i, vb := range vbs {
			if err := sets[i](vb); err != nil {
				return vbs, ErrStatusGenErr, int64(i + 1)
			}
		}
		return vbs, ErrStatusNoError, 0
	}
	return vbs, ErrStatusGenErr, 0
}

// --- index encoding helpers ---

// oidIndexString encodes a string index component: length arc + one
// arc per octet (SnmpAdminString INDEX convention).
func oidIndexString(s string) string {
	parts := []string{strconv.Itoa(len(s))}
	for i := 0; i < len(s); i++ {
		parts = append(parts, strconv.Itoa(int(s[i])))
	}
	return strings.Join(parts, ".")
}

func oidIndexBytes(b []byte) string {
	parts := []string{strconv.Itoa(len(b))}
	for _, c := range b {
		parts = append(parts, strconv.Itoa(int(c)))
	}
	return strings.Join(parts, ".")
}

// MIB snapshot of a VACM configuration (vacm tables, read-only).
func (v *VACM) MIB() *MIB {
	m := NewMIB()
	if v == nil {
		return m
	}
	// vacmContextTable: entry .1, vacmContextName .1, INDEX {name}.
	contexts := map[string]bool{"": true}
	for _, a := range v.Access {
		contexts[a.ContextPrefix] = true
	}
	for ctx := range contexts {
		oid := OIDVacmContextTable + ".1.1." + oidIndexString(ctx)
		m.SetEntry(VarBind{OID: oid, Tag: TagOctetString, Value: ctx}, nil)
	}
	// vacmSecurityToGroupTable: entry .1; columns groupName 1,
	// storageType 2 (other=1), rowStatus 3 (active=1).
	// INDEX { securityModel, securityName }.
	for _, g := range v.Groups {
		idx := strconv.Itoa(g.SecurityModel) + "." + oidIndexString(g.SecurityName)
		base := OIDVacmSecurityToGroupTable + ".1."
		m.SetEntry(VarBind{OID: base + "1." + idx, Tag: TagOctetString, Value: g.GroupName}, nil)
		m.SetEntry(VarBind{OID: base + "2." + idx, Tag: TagInteger, Value: int64(1)}, nil)
		m.SetEntry(VarBind{OID: base + "3." + idx, Tag: TagInteger, Value: int64(1)}, nil)
	}
	// vacmAccessTable: entry .1; columns contextPrefix 1,
	// securityModel 2, securityLevel 3, contextMatch 4 (prefix=2),
	// readView 5, writeView 6, notifyView 7, storageType 8,
	// rowStatus 9. INDEX { groupName, contextPrefix, securityModel,
	// securityLevel }.
	for _, a := range v.Access {
		idx := oidIndexString(a.GroupName) + "." + oidIndexString(a.ContextPrefix) +
			"." + strconv.Itoa(a.SecurityModel) + "." + strconv.Itoa(a.SecurityLevel)
		base := OIDVacmAccessTable + ".1."
		m.SetEntry(VarBind{OID: base + "1." + idx, Tag: TagOctetString, Value: a.ContextPrefix}, nil)
		m.SetEntry(VarBind{OID: base + "2." + idx, Tag: TagInteger, Value: int64(a.SecurityModel)}, nil)
		m.SetEntry(VarBind{OID: base + "3." + idx, Tag: TagInteger, Value: int64(a.SecurityLevel)}, nil)
		m.SetEntry(VarBind{OID: base + "4." + idx, Tag: TagInteger, Value: int64(2)}, nil)
		m.SetEntry(VarBind{OID: base + "5." + idx, Tag: TagOctetString, Value: a.ReadView}, nil)
		m.SetEntry(VarBind{OID: base + "6." + idx, Tag: TagOctetString, Value: a.WriteView}, nil)
		m.SetEntry(VarBind{OID: base + "7." + idx, Tag: TagOctetString, Value: a.NotifyView}, nil)
		m.SetEntry(VarBind{OID: base + "8." + idx, Tag: TagInteger, Value: int64(1)}, nil)
		m.SetEntry(VarBind{OID: base + "9." + idx, Tag: TagInteger, Value: int64(1)}, nil)
	}
	// vacmViewTreeFamilyTable: entry .1; columns viewName 1,
	// subtree 2 (OID), mask 3, type 4 (included=1, excluded=2),
	// storageType 5, rowStatus 6.
	// INDEX { viewName, subtree } (subtree arcs appended raw).
	for _, view := range v.Views {
		for _, sub := range view.Subtrees {
			idx := oidIndexString(view.Name) + "." + sub.OID
			base := OIDVacmViewTreeFamilyTable + ".1."
			typ := int64(1)
			if sub.Exclude {
				typ = 2
			}
			m.SetEntry(VarBind{OID: base + "1." + idx, Tag: TagOctetString, Value: view.Name}, nil)
			m.SetEntry(VarBind{OID: base + "2." + idx, Tag: TagOID, Value: sub.OID}, nil)
			m.SetEntry(VarBind{OID: base + "3." + idx, Tag: TagOctetString, Value: append([]byte(nil), sub.Mask...)}, nil)
			m.SetEntry(VarBind{OID: base + "4." + idx, Tag: TagInteger, Value: typ}, nil)
			m.SetEntry(VarBind{OID: base + "5." + idx, Tag: TagInteger, Value: int64(1)}, nil)
			m.SetEntry(VarBind{OID: base + "6." + idx, Tag: TagInteger, Value: int64(1)}, nil)
		}
	}
	return m
}

// --- RFC 3414 keyChange ---

// ComputeKeyChange builds a usmUserAuthKeyChange / PrivKeyChange
// value (RFC 3414 §5): random || (newKey XOR H(oldKey || random)),
// where H is the auth protocol's hash and random is len(oldKey)
// octets. newKey must be the same length as oldKey (the localized
// key length). If random is nil, fresh random octets are generated.
// The manager must SET this over an authenticated (ideally
// authPriv) session; the value alone does not prove knowledge of
// oldKey to a passive observer beyond the hash mask.
func ComputeKeyChange(a AuthProtocol, oldKey, newKey, random []byte) ([]byte, error) {
	hf, ok := a.hashFunc()
	if !ok {
		return nil, malformed("unknown auth protocol %d", int(a))
	}
	if len(oldKey) == 0 || len(newKey) != len(oldKey) {
		return nil, malformed("keyChange key length mismatch (%d vs %d)", len(oldKey), len(newKey))
	}
	if random == nil {
		random = make([]byte, len(oldKey))
		if _, err := rand.Read(random); err != nil {
			return nil, err
		}
	}
	if len(random) != len(oldKey) {
		return nil, malformed("keyChange random must be %d octets", len(oldKey))
	}
	h := hf()
	h.Write(oldKey)
	h.Write(random)
	mask := h.Sum(nil)
	out := append([]byte(nil), random...)
	for i := range newKey {
		out = append(out, newKey[i]^mask[i%len(mask)])
	}
	return out, nil
}

// ApplyKeyChange is the agent side: given the current localized key
// and a keyChange value, it recovers the new localized key.
// RFC 3414 note: the hash output may be shorter than the key for
// SHA-2 priv keys etc.; the mask cycles as in ComputeKeyChange
// (real RFC 3414 assumes hash length >= key length, true for
// MD5/SHA-1 auth keys; the cycling extension is documented here).
func ApplyKeyChange(a AuthProtocol, oldKey, value []byte) ([]byte, error) {
	hf, ok := a.hashFunc()
	if !ok {
		return nil, malformed("unknown auth protocol %d", int(a))
	}
	if len(oldKey) == 0 || len(value) != 2*len(oldKey) {
		return nil, malformed("keyChange value %d octets, want %d", len(value), 2*len(oldKey))
	}
	random, delta := value[:len(oldKey)], value[len(oldKey):]
	h := hf()
	h.Write(oldKey)
	h.Write(random)
	mask := h.Sum(nil)
	out := make([]byte, len(oldKey))
	for i := range out {
		out[i] = delta[i] ^ mask[i%len(mask)]
	}
	_ = bytes.Equal // same-key change is accepted (RFC 3414 does not forbid it)
	return out, nil
}

// BuildMIB snapshots the engine's VACM (if any) and USM users into a
// MIB and installs it as e.MIB, returning it. usmUserTable rows
// expose engineID/name/securityName/auth+priv protocol OIDs and
// writable AuthKeyChange (col 6) / PrivKeyChange (col 9) columns;
// a successful SET replaces the user's localized key (clearing the
// password, which no longer localizes to it). OwnKeyChange columns
// (7/10) are present read-only-zero in this subset (they require
// the SET to be authenticated as that same user, which Answer does
// not know — use columns 6/9 from an admin user; VACM should
// restrict write access accordingly).
func (e *V3Engine) BuildMIB() *MIB {
	var m *MIB
	if e.VACM != nil {
		m = e.VACM.MIB()
	} else {
		m = NewMIB()
	}
	names := make([]string, 0, len(e.Users))
	for name := range e.Users {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		user := e.Users[name]
		idx := oidIndexBytes(e.EngineID) + "." + oidIndexString(name)
		base := OIDUsmUserTable + ".1."
		m.SetEntry(VarBind{OID: base + "1." + idx, Tag: TagOctetString, Value: append([]byte(nil), e.EngineID...)}, nil)
		m.SetEntry(VarBind{OID: base + "2." + idx, Tag: TagOctetString, Value: name}, nil)
		m.SetEntry(VarBind{OID: base + "3." + idx, Tag: TagOctetString, Value: name}, nil)
		authOID := OIDUsmNoAuthProtocol
		switch user.AuthProtocol {
		case AuthMD5:
			authOID = OIDUsmUserAuthProtocolMD5
		case AuthSHA1:
			authOID = OIDUsmUserAuthProtocolSHA
		default:
			// RFC 7860 SHA-2 protocol OIDs are under
			// 1.3.6.1.6.3.10.1.1.{4,5,6,7} for 224/256/384/512.
			authOID = "1.3.6.1.6.3.10.1.1." + strconv.Itoa(3+int(user.AuthProtocol))
		}
		if user.AuthPassword == "" && len(user.AuthKey) == 0 {
			authOID = OIDUsmNoAuthProtocol
		}
		m.SetEntry(VarBind{OID: base + "5." + idx, Tag: TagOID, Value: authOID}, nil)
		privOID := OIDUsmNoPrivProtocol
		switch user.PrivProtocol {
		case PrivDES:
			privOID = OIDUsmUserPrivProtocolDES
		case PrivAES128:
			privOID = OIDUsmUserPrivProtocolAES128
		case PrivAES192:
			privOID = "1.3.6.1.6.3.10.1.2.5" // Blumenthal draft assignment, documented subset
		case PrivAES256:
			privOID = "1.3.6.1.6.3.10.1.2.6"
		}
		if user.PrivPassword == "" && len(user.PrivKey) == 0 {
			privOID = OIDUsmNoPrivProtocol
		}
		m.SetEntry(VarBind{OID: base + "8." + idx, Tag: TagOID, Value: privOID}, nil)
		// KeyChange columns read back as zero-length (RFC 3414).
		u := user
		m.SetEntry(VarBind{OID: base + "6." + idx, Tag: TagOctetString, Value: []byte{}},
			func(vb VarBind) error { return e.applyUserKeyChange(u, vb, false) })
		m.SetEntry(VarBind{OID: base + "7." + idx, Tag: TagOctetString, Value: []byte{}}, nil)
		m.SetEntry(VarBind{OID: base + "9." + idx, Tag: TagOctetString, Value: []byte{}},
			func(vb VarBind) error { return e.applyUserKeyChange(u, vb, true) })
		m.SetEntry(VarBind{OID: base + "10." + idx, Tag: TagOctetString, Value: []byte{}}, nil)
		m.SetEntry(VarBind{OID: base + "12." + idx, Tag: TagInteger, Value: int64(1)}, nil)
		m.SetEntry(VarBind{OID: base + "13." + idx, Tag: TagInteger, Value: int64(1)}, nil)
	}
	e.MIB = m
	return m
}

func (e *V3Engine) applyUserKeyChange(user *V3User, vb VarBind, priv bool) error {
	value, ok := vb.Value.([]byte)
	if !ok {
		if s, isStr := vb.Value.(string); isStr {
			value, ok = []byte(s), true
		}
	}
	if !ok {
		return malformed("keyChange value is not an OCTET STRING")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if priv {
		old := user.privKey(e.EngineID)
		// The stored localized priv key may be longer than the
		// cipher key (AES extension truncates). KeyChange operates
		// on the localized key as stored/derived pre-extension:
		// use PrivKey if set, else derive from password.
		raw := user.PrivKey
		if len(raw) == 0 && user.PrivPassword != "" {
			raw, _ = PasswordToKey(user.AuthProtocol, user.PrivPassword, e.EngineID)
		}
		if len(raw) == 0 {
			raw = old
		}
		newKey, err := ApplyKeyChange(user.AuthProtocol, raw, value)
		if err != nil {
			return err
		}
		user.PrivKey = newKey
		user.PrivPassword = ""
		return nil
	}
	old := user.authKey(e.EngineID)
	newKey, err := ApplyKeyChange(user.AuthProtocol, old, value)
	if err != nil {
		return err
	}
	user.AuthKey = newKey
	user.AuthPassword = ""
	return nil
}
