package dtls

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Session resumption: stateless tickets (RFC 5077) and a session-ID
// cache. Both carry the same sessionState; the ticket is that state
// AES-256-GCM-encrypted under the server ticket key, so any server
// sharing Config.SessionTicketKey can resume it without shared
// memory. The client keeps the master secret in SessionState (the
// ticket alone is opaque to it, as in TLS).

// SessionState is client-side resumption state from a previous
// connection. Obtain it from Conn.SessionState and pass it as
// Config.ClientSession on the next connection. It contains the
// master secret: treat it as a credential and do not log it.
type SessionState struct {
	SessionID []byte
	Ticket    []byte
	// TicketLifetime is the server-advertised ticket lifetime.
	TicketLifetime time.Duration

	master           []byte
	suite            uint16
	ems              bool
	negotiatedProto  string
	srtpProfile      uint16
	srtpSelected     bool
	peerCertificates []*x509.Certificate
	expiry           time.Time
}

func (s *SessionState) clone() *SessionState {
	if s == nil {
		return nil
	}
	out := *s
	out.SessionID = append([]byte(nil), s.SessionID...)
	out.Ticket = append([]byte(nil), s.Ticket...)
	out.master = append([]byte(nil), s.master...)
	return &out
}

// valid reports whether the state is usable for resumption now.
func (s *SessionState) valid() bool {
	if s == nil || len(s.master) != masterSecretLen || !isKnownSuite(s.suite) {
		return false
	}
	if len(s.SessionID) == 0 && len(s.Ticket) == 0 {
		return false
	}
	if !s.expiry.IsZero() && time.Now().After(s.expiry) {
		return false
	}
	return true
}

// sessionData is the server-side view of a resumable session, stored
// in the cache and inside tickets.
type sessionData struct {
	master          []byte
	suite           uint16
	ems             bool
	sessionID       []byte
	negotiatedProto string
	srtpProfile     uint16
	srtpSelected    bool
	expiry          time.Time
}

// SessionCache is a bounded in-memory session-ID cache for servers.
// Safe for concurrent use. Expired entries are evicted lazily and
// the oldest entries are dropped when full.
type SessionCache struct {
	mu      sync.Mutex
	max     int
	entries map[string]*sessionData
	order   []string
}

// NewSessionCache creates a cache holding at most max sessions
// (max <= 0 means 1024).
func NewSessionCache(max int) *SessionCache {
	if max <= 0 {
		max = 1024
	}
	return &SessionCache{max: max, entries: make(map[string]*sessionData)}
}

func (c *SessionCache) put(id []byte, data *sessionData) {
	if len(id) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	key := string(id)
	if _, exists := c.entries[key]; !exists {
		c.order = append(c.order, key)
	}
	cp := *data
	cp.master = append([]byte(nil), data.master...)
	cp.sessionID = append([]byte(nil), id...)
	c.entries[key] = &cp
	for len(c.entries) > c.max && len(c.order) > 0 {
		oldest := c.order[0]
		c.order = c.order[1:]
		delete(c.entries, oldest)
	}
}

func (c *SessionCache) get(id []byte) *sessionData {
	if len(id) == 0 {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	data, ok := c.entries[string(id)]
	if !ok {
		return nil
	}
	if time.Now().After(data.expiry) {
		delete(c.entries, string(id))
		return nil
	}
	cp := *data
	cp.master = append([]byte(nil), data.master...)
	return &cp
}

// Len reports the number of cached sessions (including not yet
// lazily-expired ones).
func (c *SessionCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// --- Ticket encode/decode ---
//
// Plaintext layout (all integers big-endian):
//   version(1)=1 | suite(2) | ems(1) | expiryUnix(8) |
//   sessionID vec8 | master vec8 | alpn vec8 |
//   srtpSelected(1) | srtpProfile(2)
// Wire ticket: version(1)=1 | nonce(12) | AES-GCM ciphertext.

const ticketVersion = 1

func encodeSessionData(d *sessionData) []byte {
	var b bytes.Buffer
	b.WriteByte(ticketVersion)
	var tmp [8]byte
	binary.BigEndian.PutUint16(tmp[0:2], d.suite)
	b.Write(tmp[0:2])
	if d.ems {
		b.WriteByte(1)
	} else {
		b.WriteByte(0)
	}
	binary.BigEndian.PutUint64(tmp[:], uint64(d.expiry.Unix()))
	b.Write(tmp[:])
	b.WriteByte(byte(len(d.sessionID)))
	b.Write(d.sessionID)
	b.WriteByte(byte(len(d.master)))
	b.Write(d.master)
	b.WriteByte(byte(len(d.negotiatedProto)))
	b.WriteString(d.negotiatedProto)
	if d.srtpSelected {
		b.WriteByte(1)
	} else {
		b.WriteByte(0)
	}
	binary.BigEndian.PutUint16(tmp[0:2], d.srtpProfile)
	b.Write(tmp[0:2])
	return b.Bytes()
}

func decodeSessionData(b []byte) (*sessionData, error) {
	r := &reader{b: b}
	if v := r.u8(); v != ticketVersion {
		return nil, fmt.Errorf("dtls: unknown ticket version %d", v)
	}
	d := &sessionData{}
	d.suite = r.u16()
	d.ems = r.u8() != 0
	exp := r.bytes(8)
	if r.err != nil {
		return nil, errors.New("dtls: malformed ticket plaintext")
	}
	d.expiry = time.Unix(int64(binary.BigEndian.Uint64(exp)), 0)
	d.sessionID = r.vec8()
	d.master = r.vec8()
	d.negotiatedProto = string(r.vec8())
	d.srtpSelected = r.u8() != 0
	d.srtpProfile = r.u16()
	if r.err != nil {
		return nil, errors.New("dtls: malformed ticket plaintext")
	}
	if !isKnownSuite(d.suite) || len(d.master) != masterSecretLen {
		return nil, errors.New("dtls: ticket carries invalid session")
	}
	return d, nil
}

func ticketAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func encryptTicket(key []byte, d *sessionData) ([]byte, error) {
	aead, err := ticketAEAD(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := []byte{ticketVersion}
	out = append(out, nonce...)
	out = aead.Seal(out, nonce, encodeSessionData(d), []byte("sutra-dtls-ticket-v1"))
	return out, nil
}

func decryptTicket(key, ticket []byte) (*sessionData, error) {
	aead, err := ticketAEAD(key)
	if err != nil {
		return nil, err
	}
	if len(ticket) < 1+aead.NonceSize()+aead.Overhead() || ticket[0] != ticketVersion {
		return nil, errors.New("dtls: malformed session ticket")
	}
	nonce := ticket[1 : 1+aead.NonceSize()]
	plain, err := aead.Open(nil, nonce, ticket[1+aead.NonceSize():], []byte("sutra-dtls-ticket-v1"))
	if err != nil {
		return nil, errors.New("dtls: session ticket authentication failed")
	}
	d, err := decodeSessionData(plain)
	if err != nil {
		return nil, err
	}
	if time.Now().After(d.expiry) {
		return nil, errors.New("dtls: session ticket expired")
	}
	return d, nil
}

// buildNewSessionTicket builds the NewSessionTicket body:
// ticket_lifetime(4) || ticket vec16 (RFC 5077 §3.3).
func buildNewSessionTicket(lifetime time.Duration, ticket []byte) []byte {
	out := make([]byte, 4+2+len(ticket))
	binary.BigEndian.PutUint32(out[0:4], uint32(lifetime/time.Second))
	binary.BigEndian.PutUint16(out[4:6], uint16(len(ticket)))
	copy(out[6:], ticket)
	return out
}

func parseNewSessionTicket(body []byte) (lifetime uint32, ticket []byte, err error) {
	r := &reader{b: body}
	raw := r.bytes(4)
	ticket = r.vec16()
	if r.err != nil {
		return 0, nil, fmt.Errorf("dtls: malformed NewSessionTicket: %w", r.err)
	}
	return binary.BigEndian.Uint32(raw), ticket, nil
}
