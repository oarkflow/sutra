// Package smb2 implements a subset of SMB2 (MS-SMB2): the 64-byte header
// codec, NEGOTIATE, SESSION_SETUP with an NTLMSSP negotiate/challenge/
// authenticate exchange (raw or SPNEGO-wrapped), TREE_CONNECT, and
// CREATE/READ/WRITE/CLOSE over a single in-memory share, plus
// ECHO/TREE_DISCONNECT/LOGOFF, compounding (related and unrelated),
// an oplock/lease subset, and message signing, over the NetBIOS
// session-service framing used on TCP/445.
//
// Authentication, plainly: with Options.Passwords/NTHashes configured,
// SESSION_SETUP verifies the NTLMv2 response against the account NT
// hash and a per-session random challenge (wrong password ->
// STATUS_LOGON_FAILURE) and derives a session key; RequireSigning
// then verifies HMAC-SHA256 (SMB2.x) or AES-CMAC (SMB3.0/3.0.2)
// signatures and signs responses. Without credentials configured, any
// claimed username (including anonymous) is accepted and signing is
// flag-only — a legacy test mode, not authentication. Even verified
// NTLMv2 proves knowledge of the NT hash, not the password; relay
// detection needs EPA channel binding + MIC (epa.go, Options.
// RequireEPA/RequireMIC). Kerberos (AES256-CTS-HMAC-SHA1-96,
// kerberos.go) is accepted when Options.KerberosServiceKey is set,
// raw or SPNEGO-wrapped, with AP-REP mutual authentication.
//
// Other honest limits: dialect selection is capped at SMB 3.0.2 (no
// 3.1.1 negotiate contexts / preauth integrity / 3.1.1 signing), no
// encryption, one disk share (no IPC$/pipes, no DFS), oplock/lease
// subset without break-ack waiting, no QUERY_DIRECTORY, QUERY_INFO/
// SET_INFO, LOCK, IOCTL, CHANGE_NOTIFY, or credits
// accounting beyond a fixed grant. Share ACLs (acl.go), lease v2
// and durable handles are supported. It is a wire-shape subset, not a
// Samba/Windows file server.
package smb2

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this protocol.
const Definition = `
// tier: B; oracle: Samba, Windows SMB client, raw-wire tests
protocol smb2 {
  version "3.0.2-subset"
  bearer tcp:445
  security none | spnego_native
  framing netbios_length_u32be_header64le_body
  message header { magic fe_smb; command u16le; message_id u64le; session_id u64le }
  message negotiate { dialects list_u16le }
  map negotiate -> session.negotiate
  map echo -> control.ping
  map create -> file.open
  map read -> file.read
  map write -> file.write
  compliance { max_message: 1mb }
}
`

// Magic is the SMB2 protocol id: 0xFE 'S' 'M' 'B'.
var Magic = [4]byte{0xFE, 'S', 'M', 'B'}

// HeaderLen is the fixed SMB2 header size.
const HeaderLen = 64

// Commands (MS-SMB2 2.2.1.2).
const (
	CmdNegotiate      = 0
	CmdSessionSetup   = 1
	CmdLogoff         = 2
	CmdTreeConnect    = 3
	CmdTreeDisconnect = 4
	CmdCreate         = 5
	CmdClose          = 6
	CmdFlush          = 7
	CmdRead           = 8
	CmdWrite          = 9
	CmdLock           = 10
	CmdIoctl          = 11
	CmdCancel         = 12
	CmdEcho           = 13
	CmdQueryDirectory = 14
	CmdChangeNotify   = 15
	CmdQueryInfo      = 16
	CmdSetInfo        = 17
)

// Dialects.
const (
	Dialect202 = 0x0202
	Dialect210 = 0x0210
	Dialect300 = 0x0300
	Dialect302 = 0x0302
	Dialect311 = 0x0311
)

// Status codes used by this subset.
const (
	StatusSuccess      = 0x00000000
	StatusNotSupported = 0xC00000BB
	StatusInvalidParam = 0xC000000D
)

// Header is the 64-byte SMB2 packet header (little-endian).
type Header struct {
	CreditCharge  uint16
	Status        uint32 // NTSTATUS in responses; channel sequence in requests
	Command       uint16
	CreditRequest uint16 // credits requested (request) / granted (response)
	Flags         uint32
	NextCommand   uint32
	MessageID     uint64
	ProcessID     uint32 // async id when Flags has SMB2_FLAGS_ASYNC_COMMAND
	TreeID        uint32
	SessionID     uint64
	Signature     [16]byte
}

// Header flags (MS-SMB2 2.2.1.2).
const (
	FlagServerToRedir = 0x00000001 // response
	FlagAsyncCommand  = 0x00000002
	FlagRelatedOps    = 0x00000004 // compounded related operation
	FlagSigned        = 0x00000008 // SMB2_FLAGS_SIGNED
	FlagDFSOperations = 0x10000000
	FlagReplayOp      = 0x20000000
)

// Signed reports whether the SMB2_FLAGS_SIGNED flag is set. The
// signature itself is verified only when the session has a derived
// signing key (credentials configured); otherwise the flag is merely
// inspected for Options.RequireSigning.
func (h Header) Signed() bool { return h.Flags&FlagSigned != 0 }

// Security modes (NEGOTIATE / SESSION_SETUP).
const (
	SecurityModeSigningEnabled  = 0x0001
	SecurityModeSigningRequired = 0x0002
)

// EncodeHeader serializes the header.
func (h Header) EncodeHeader() []byte {
	b := make([]byte, HeaderLen)
	copy(b[0:4], Magic[:])
	binary.LittleEndian.PutUint16(b[4:6], HeaderLen) // structure size
	binary.LittleEndian.PutUint16(b[6:8], h.CreditCharge)
	binary.LittleEndian.PutUint32(b[8:12], h.Status)
	binary.LittleEndian.PutUint16(b[12:14], h.Command)
	binary.LittleEndian.PutUint16(b[14:16], h.CreditRequest)
	binary.LittleEndian.PutUint32(b[16:20], h.Flags)
	binary.LittleEndian.PutUint32(b[20:24], h.NextCommand)
	binary.LittleEndian.PutUint64(b[24:32], h.MessageID)
	binary.LittleEndian.PutUint32(b[32:36], h.ProcessID)
	binary.LittleEndian.PutUint32(b[36:40], h.TreeID)
	binary.LittleEndian.PutUint64(b[40:48], h.SessionID)
	copy(b[48:64], h.Signature[:])
	return b
}

// DecodeHeader parses the header from the front of b, returning it and
// the remaining body bytes.
func DecodeHeader(b []byte) (Header, []byte, error) {
	var h Header
	if len(b) < HeaderLen {
		return h, nil, fmt.Errorf("%w: short smb2 header", kernel.ErrMalformed)
	}
	if [4]byte(b[0:4]) != Magic {
		return h, nil, fmt.Errorf("%w: bad smb2 magic", kernel.ErrMalformed)
	}
	if ss := binary.LittleEndian.Uint16(b[4:6]); ss != HeaderLen {
		return h, nil, fmt.Errorf("%w: bad smb2 header structure size %d", kernel.ErrMalformed, ss)
	}
	h.CreditCharge = binary.LittleEndian.Uint16(b[6:8])
	h.Status = binary.LittleEndian.Uint32(b[8:12])
	h.Command = binary.LittleEndian.Uint16(b[12:14])
	h.CreditRequest = binary.LittleEndian.Uint16(b[14:16])
	h.Flags = binary.LittleEndian.Uint32(b[16:20])
	h.NextCommand = binary.LittleEndian.Uint32(b[20:24])
	h.MessageID = binary.LittleEndian.Uint64(b[24:32])
	h.ProcessID = binary.LittleEndian.Uint32(b[32:36])
	h.TreeID = binary.LittleEndian.Uint32(b[36:40])
	h.SessionID = binary.LittleEndian.Uint64(b[40:48])
	copy(h.Signature[:], b[48:64])
	return h, b[HeaderLen:], nil
}

// NegotiateRequest is the parsed NEGOTIATE request body.
type NegotiateRequest struct {
	SecurityMode uint16
	Capabilities uint32
	ClientGUID   [16]byte
	Dialects     []uint16
}

// ParseNegotiateRequest parses a NEGOTIATE request body.
func ParseNegotiateRequest(body []byte) (*NegotiateRequest, error) {
	// StructureSize(2)=36, DialectCount(2), SecurityMode(2), Reserved(2),
	// Capabilities(4), ClientGuid(16), then 3.1.1 fields(8) = 36 fixed.
	if len(body) < 36 {
		return nil, fmt.Errorf("%w: short smb2 negotiate request", kernel.ErrMalformed)
	}
	if ss := binary.LittleEndian.Uint16(body[0:2]); ss != 36 {
		return nil, fmt.Errorf("%w: bad negotiate structure size %d", kernel.ErrMalformed, ss)
	}
	count := int(binary.LittleEndian.Uint16(body[2:4]))
	if count == 0 || len(body) < 36+2*count {
		return nil, fmt.Errorf("%w: smb2 dialect list truncated", kernel.ErrMalformed)
	}
	r := &NegotiateRequest{
		SecurityMode: binary.LittleEndian.Uint16(body[4:6]),
		Capabilities: binary.LittleEndian.Uint32(body[8:12]),
	}
	copy(r.ClientGUID[:], body[12:28])
	for i := 0; i < count; i++ {
		r.Dialects = append(r.Dialects, binary.LittleEndian.Uint16(body[36+2*i:38+2*i]))
	}
	return r, nil
}

// ChooseDialect picks the highest dialect this subset supports (capped at
// 3.0.2; see package doc). ok is false if there is no common dialect.
func ChooseDialect(offered []uint16) (uint16, bool) {
	best := uint16(0)
	for _, d := range offered {
		switch d {
		case Dialect202, Dialect210, Dialect300, Dialect302:
			if d > best {
				best = d
			}
		}
	}
	return best, best != 0
}

// EncodeNegotiateResponse builds the NEGOTIATE response body with an
// empty security buffer and security mode 0 (signing neither enabled
// nor required).
func EncodeNegotiateResponse(dialect uint16, serverGUID [16]byte) []byte {
	return EncodeNegotiateResponseWithMode(dialect, serverGUID, 0)
}

// EncodeNegotiateResponseWithMode is EncodeNegotiateResponse with an
// explicit security mode (signing enabled/required bits).
func EncodeNegotiateResponseWithMode(dialect uint16, serverGUID [16]byte, securityMode uint16) []byte {
	b := make([]byte, 64)
	binary.LittleEndian.PutUint16(b[0:2], 65) // structure size (64 + variable byte)
	binary.LittleEndian.PutUint16(b[2:4], securityMode)
	binary.LittleEndian.PutUint16(b[4:6], dialect)
	binary.LittleEndian.PutUint16(b[6:8], 0) // negotiate context count
	copy(b[8:24], serverGUID[:])
	binary.LittleEndian.PutUint32(b[24:28], 0)                    // capabilities
	binary.LittleEndian.PutUint32(b[28:32], 1<<20)                // max transact size
	binary.LittleEndian.PutUint32(b[32:36], 1<<20)                // max read size
	binary.LittleEndian.PutUint32(b[36:40], 1<<20)                // max write size
	binary.LittleEndian.PutUint64(b[40:48], filetime(time.Now())) // system time
	binary.LittleEndian.PutUint64(b[48:56], 0)                    // server start time
	binary.LittleEndian.PutUint16(b[56:58], HeaderLen+64)         // security buffer offset
	binary.LittleEndian.PutUint16(b[58:60], 0)                    // security buffer length
	binary.LittleEndian.PutUint32(b[60:64], 0)                    // negotiate context offset
	return b
}

// filetime converts to Windows FILETIME (100ns ticks since 1601).
func filetime(t time.Time) uint64 {
	return uint64(t.Unix())*10_000_000 + 116444736000000000
}

// MaxMessage bounds one NetBIOS-framed message.
const MaxMessage = 1 << 20

// ReadMessage reads one NetBIOS-session-framed SMB2 message (4-byte
// length prefix whose top byte is the session message type, 0).
func ReadMessage(r io.Reader) ([]byte, error) {
	var prefix [4]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint32(prefix[:]) & 0x00ffffff)
	if n <= 0 || n > MaxMessage {
		return nil, fmt.Errorf("%w: bad smb2 message length %d", kernel.ErrMalformed, n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// WriteMessage frames and writes one SMB2 message.
func WriteMessage(w io.Writer, msg []byte) error {
	prefix := binary.BigEndian.AppendUint32(nil, uint32(len(msg)))
	if _, err := w.Write(prefix); err != nil {
		return err
	}
	_, err := w.Write(msg)
	return err
}

// Options configures the server.
type Options struct {
	ServerGUID [16]byte // default: fixed "sutra" GUID
	Credits    uint16   // credits granted per response, default 1
	// ShareName is the single disk share served by TREE_CONNECT
	// (case-insensitive). Default "share".
	ShareName string
	// Files seeds the in-memory share (slash or backslash paths ->
	// contents); parent directories are created implicitly. The share
	// is shared across connections and mutated by CREATE/WRITE/CLOSE.
	Files map[string][]byte
	// Dirs seeds empty directories in the share.
	Dirs []string
	// AllowedUsers, if non-empty, restricts SESSION_SETUP to these
	// usernames (case-insensitive). Without Passwords/NTHashes this
	// filters the *claimed* name only and proves nothing.
	AllowedUsers []string
	// Passwords maps username -> password. If Passwords or NTHashes
	// is non-empty, SESSION_SETUP requires a valid NTLMv2 response
	// for a configured account; wrong password / unknown user /
	// anonymous all fail with STATUS_LOGON_FAILURE. Usernames match
	// case-insensitively.
	Passwords map[string]string
	// NTHashes maps username -> 16-byte NT hash (see NTHash). An NT
	// hash is password-equivalent for NTLM; treat this map as
	// credential material. Takes precedence over Passwords for the
	// same user.
	NTHashes map[string][]byte
	// Domain, if set, is the only domain accepted in SESSION_SETUP
	// (case-insensitive) and is the domain used for NTOWFv2
	// verification. If empty, the client-sent domain is used as-is.
	Domain string
	// ReadOnly rejects CREATE dispositions that create/overwrite,
	// WRITE, and delete-on-close with STATUS_ACCESS_DENIED.
	ReadOnly bool
	// RequireSigning advertises signing-required in NEGOTIATE and
	// rejects unsigned post-session requests. When the session has a
	// derived signing key (credentials configured and verified),
	// signatures are actually verified (HMAC-SHA256 for SMB2.x,
	// AES-CMAC for SMB3.0/3.0.2) and responses are signed. Without a
	// session key it degrades to flag-only handling, which is NOT
	// message integrity.
	RequireSigning bool
	// TargetName is the NTLMSSP challenge target name. Default "SUTRA".
	TargetName string
	// ShareACL, if non-empty, is enforced per-share by user/group
	// (acl.go): tree connect requires a net allow, CREATE/READ/
	// WRITE check granted bits. UserGroups maps group -> usernames
	// ("Everyone" is implicit). Only as strong as authentication:
	// with no credentials the username is merely claimed.
	ShareACL   []ShareACE
	UserGroups map[string][]string
	// KerberosServiceKey enables Kerberos session setup: the
	// service long-term key (16 or 32 bytes) tickets are encrypted
	// under. KerberosEType defaults to AES256 (32-byte key) or
	// AES128 (16-byte). KerberosPrincipal (e.g.
	// "cifs/host.example@EXAMPLE.COM"), if set, must match the
	// ticket sname. The session signing key is the ticket session
	// key (or authenticator subkey when present).
	KerberosServiceKey []byte
	KerberosEType      int
	KerberosPrincipal  string
	// RequireEPA requires channel binding: NTLM authenticate must
	// carry MsvAvChannelBindings == ChannelBindingsHash, and
	// Kerberos authenticators must carry the 0x8003 checksum with
	// that hash. ChannelBindingsHash is the 16-byte MD5 bindings
	// hash (epa.go; TLSChannelBindingsHash for TLS). Without
	// RequireEPA, bindings are not checked (no relay protection).
	RequireEPA          bool
	ChannelBindingsHash []byte
	// RequireMIC requires a valid NTLMSSP MIC on authenticate
	// (epa.go). Clients that send no MIC are rejected.
	RequireMIC bool
}

func (o Options) withDefaults() Options {
	if o.ServerGUID == ([16]byte{}) {
		copy(o.ServerGUID[:], "sutra-smb2-guid!")
	}
	if o.Credits == 0 {
		o.Credits = 1
	}
	if o.ShareName == "" {
		o.ShareName = "share"
	}
	if o.TargetName == "" {
		o.TargetName = "SUTRA"
	}
	return o
}

// Serve binds addr and serves the NEGOTIATE / SESSION_SETUP /
// TREE_CONNECT / CREATE / READ / WRITE / CLOSE / ECHO subset in a
// goroutine. Other commands get STATUS_NOT_SUPPORTED with an SMB2 error
// response body (structure size 9). NEGOTIATE, SESSION_SETUP,
// TREE_CONNECT and CREATE/WRITE are forwarded to h (if non-nil); a
// handler error on CREATE/WRITE denies it with STATUS_ACCESS_DENIED.
// Caller closes the listener.
func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

// ServeWithOptions is Serve with explicit options (share contents,
// claimed-user filter, read-only, signing-flag enforcement).
func ServeWithOptions(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	opts = opts.withDefaults()
	srv := &server{h: h, opts: opts, share: newShare(opts.Files, opts.Dirs),
		opens: map[uint64]*openFile{}, replay: NewKerbReplayCache()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.serveConn(c)
		}
	}()
	return ln, nil
}

type server struct {
	h     kernel.Handler
	opts  Options
	share *share

	mu          sync.Mutex
	nextSession uint64
	nextTree    uint32
	nextFile    uint64
	opens       map[uint64]*openFile // all open handles, for oplock breaks
	replay      *KerbReplayCache     // Kerberos authenticator replay cache
}

type session struct {
	id            uint64
	user          string // claimed; verified only if authenticated
	domain        string
	guest         bool
	challenge     [8]byte
	done          bool   // authenticate step completed
	authenticated bool   // NTLMv2/Kerberos verified against credentials
	signingKey    []byte // exported session key, nil unless authenticated
	// Raw negotiate/challenge tokens for MIC verification (epa.go).
	negotiateRaw []byte
	challengeRaw []byte
}

type tree struct {
	id        uint32
	sessionID uint64
	access    uint32 // granted ShareAccess bits (acl.go)
}

type openFile struct {
	id            uint64
	treeID        uint32
	sessionID     uint64
	path          string // normalized share path, "" = root
	isDir         bool
	deleteOnClose bool
	// Oplock/lease state (oplock.go) and the owning connection's
	// writer for break notifications.
	oplockLevel    byte
	hasLease       bool
	leaseKey       [16]byte
	leaseState     uint32
	leaseVersion   int
	leaseEpoch     uint16
	leaseParentKey [16]byte
	writer         func([]byte) error
	// Durable handle state (acl.go).
	user            string
	durable         bool
	durableGUID     [16]byte
	hasDurableGUID  bool
	durableTimeout  time.Duration
	disconnected    bool
	disconnectUntil time.Time
}

type connState struct {
	sessions     map[uint64]*session
	trees        map[uint32]*tree
	handles      map[uint64]*openFile
	securityMode uint16 // client's NEGOTIATE security mode
	dialect      uint16 // negotiated dialect, 0 before NEGOTIATE
	writer       func([]byte) error
}

func (srv *server) notify(op, target, principal string, body []byte) error {
	if srv.h == nil {
		return nil
	}
	_, err := srv.h.Handle(context.Background(), &kernel.Interaction{
		Protocol: "smb2", Kind: kernel.KindSession, Operation: op,
		Target: target, Principal: principal, Body: body})
	return err
}

func (srv *server) serveConn(c net.Conn) {
	st := &connState{sessions: map[uint64]*session{}, trees: map[uint32]*tree{},
		handles: map[uint64]*openFile{}}
	defer func() {
		c.Close()
		// Connection drop: non-durable opens die with it; durable
		// opens are retained for reclaim until their timeout.
		srv.mu.Lock()
		for fid, f := range st.handles {
			if f.durable {
				f.disconnected = true
				f.writer = nil
				f.disconnectUntil = time.Now().Add(f.durableTimeout)
			} else {
				delete(srv.opens, fid)
			}
		}
		srv.mu.Unlock()
	}()
	var writeMu sync.Mutex
	st.writer = func(msg []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return WriteMessage(c, msg)
	}
	for {
		msg, err := ReadMessage(c)
		if err != nil {
			return
		}
		subs, err := SplitCompound(msg)
		if err != nil {
			return
		}
		var responses [][]byte
		var prevResp Header
		var prevStatus uint32
		var prevFileID uint64
		for i, sub := range subs {
			hdr := sub.Header
			body := append([]byte(nil), sub.Body...)
			related := i > 0 && hdr.Flags&FlagRelatedOps != 0
			if related {
				if hdr.SessionID == 0 {
					hdr.SessionID = prevResp.SessionID
				}
				if hdr.TreeID == 0 || hdr.TreeID == 0xFFFFFFFF {
					hdr.TreeID = prevResp.TreeID
				}
				if prevFileID != 0 {
					substituteFileID(hdr.Command, body, prevFileID)
				}
			}
			resp := Header{
				Command:       hdr.Command,
				CreditRequest: srv.opts.Credits,
				Flags:         FlagServerToRedir,
				MessageID:     hdr.MessageID,
				SessionID:     hdr.SessionID,
				TreeID:        hdr.TreeID,
			}
			var status uint32
			var respBody []byte
			if related && prevStatus != StatusSuccess &&
				prevStatus != StatusMoreProcessingRequired {
				// Dependent on a failed related request: do not execute.
				status = StatusInvalidParam
			} else if !srv.verifyRequestSignature(st, hdr, sub.Raw) {
				status = StatusAccessDenied
			} else {
				status, respBody = srv.dispatch(st, hdr, body, &resp)
			}
			resp.Status = status
			if status != StatusSuccess && status != StatusMoreProcessingRequired && respBody == nil {
				respBody = errorBody()
			}
			respMsg := append(resp.EncodeHeader(), respBody...)
			respMsg = srv.maybeSignResponse(st, hdr, resp, respMsg)
			responses = append(responses, respMsg)
			prevResp, prevStatus = resp, status
			if hdr.Command == CmdCreate {
				prevFileID = 0
				if status == StatusSuccess && len(respBody) >= 80 {
					prevFileID = binary.LittleEndian.Uint64(respBody[72:80])
				}
			}
		}
		if err := st.writer(JoinCompound(responses)); err != nil {
			return
		}
	}
}

// substituteFileID replaces an all-ones FileId in a related compound
// READ/WRITE/CLOSE body with the previous CREATE's file id.
func substituteFileID(cmd uint16, body []byte, fileID uint64) {
	var persistentAt, volatileAt int
	switch cmd {
	case CmdRead, CmdWrite:
		persistentAt, volatileAt = 16, 24
	case CmdClose:
		persistentAt, volatileAt = 8, 16
	default:
		return
	}
	if len(body) < volatileAt+8 {
		return
	}
	if binary.LittleEndian.Uint64(body[volatileAt:]) == 0xFFFFFFFFFFFFFFFF {
		binary.LittleEndian.PutUint64(body[persistentAt:], fileID)
		binary.LittleEndian.PutUint64(body[volatileAt:], fileID)
	}
}

func (srv *server) signingAlg(st *connState) SigningAlgorithm {
	alg := SigningAlgorithmForDialect(st.dialect)
	if alg == SigningNone {
		return SigningHMACSHA256 // pre-negotiate fallback; see signing.go
	}
	return alg
}

// verifyRequestSignature enforces signing when the session has a
// derived key: a signed request must verify, and with RequireSigning
// an unsigned post-session request is rejected. Without a session key
// this returns true (flag-only handling lives in dispatch).
func (srv *server) verifyRequestSignature(st *connState, hdr Header, raw []byte) bool {
	if hdr.Command == CmdNegotiate || hdr.Command == CmdSessionSetup {
		return true
	}
	sess, ok := st.sessions[hdr.SessionID]
	if !ok || !sess.done || len(sess.signingKey) == 0 {
		return true
	}
	if !hdr.Signed() {
		return !srv.opts.RequireSigning
	}
	return VerifySignature(srv.signingAlg(st), sess.signingKey, raw)
}

// maybeSignResponse signs the response when the session has a key and
// signing is required or the request was signed.
func (srv *server) maybeSignResponse(st *connState, reqHdr, respHdr Header, respMsg []byte) []byte {
	if reqHdr.Command == CmdNegotiate || reqHdr.Command == CmdSessionSetup {
		return respMsg
	}
	if !srv.opts.RequireSigning && !reqHdr.Signed() {
		return respMsg
	}
	sess, ok := st.sessions[respHdr.SessionID]
	if !ok || len(sess.signingKey) == 0 {
		return respMsg
	}
	signed, err := SignMessage(srv.signingAlg(st), sess.signingKey, respMsg)
	if err != nil {
		return respMsg
	}
	return signed
}

// dispatch handles one command, mutating resp's SessionID/TreeID when a
// new session/tree is assigned. A nil body with an error status gets
// the standard error body from the caller.
func (srv *server) dispatch(st *connState, hdr Header, body []byte, resp *Header) (uint32, []byte) {
	// Signing-flag enforcement for sessions without a derived key
	// (no-credentials mode): unsigned post-session requests are
	// rejected when RequireSigning is set. With a key, real
	// verification already happened in verifyRequestSignature.
	if srv.opts.RequireSigning && hdr.Command != CmdNegotiate &&
		hdr.Command != CmdSessionSetup && !hdr.Signed() {
		if sess, ok := st.sessions[hdr.SessionID]; ok && sess.done {
			return StatusAccessDenied, nil
		}
	}
	switch hdr.Command {
	case CmdNegotiate:
		req, err := ParseNegotiateRequest(body)
		if err != nil {
			return StatusInvalidParam, nil
		}
		dialect, ok := ChooseDialect(req.Dialects)
		if !ok {
			return StatusNotSupported, nil
		}
		st.securityMode = req.SecurityMode
		st.dialect = dialect
		_ = srv.notify("session.negotiate", "", "", nil)
		mode := uint16(0)
		if srv.opts.RequireSigning {
			mode = SecurityModeSigningRequired | SecurityModeSigningEnabled
		}
		return StatusSuccess, EncodeNegotiateResponseWithMode(dialect, srv.opts.ServerGUID, mode)
	case CmdEcho:
		return StatusSuccess, []byte{4, 0, 0, 0} // structure size 4, reserved
	case CmdSessionSetup:
		return srv.sessionSetup(st, hdr, body, resp)
	case CmdLogoff:
		if _, ok := st.sessions[hdr.SessionID]; !ok {
			return StatusUserSessionDeleted, nil
		}
		srv.dropSession(st, hdr.SessionID)
		return StatusSuccess, []byte{4, 0, 0, 0}
	case CmdTreeConnect:
		return srv.treeConnect(st, hdr, body, resp)
	case CmdTreeDisconnect:
		if _, ok := st.trees[hdr.TreeID]; !ok {
			return StatusInvalidHandle, nil
		}
		srv.dropTree(st, hdr.TreeID)
		return StatusSuccess, []byte{4, 0, 0, 0}
	case CmdCreate, CmdRead, CmdWrite, CmdClose:
		return srv.fileOp(st, hdr, body)
	default:
		return StatusNotSupported, nil
	}
}

func (srv *server) dropSession(st *connState, id uint64) {
	for treeID, tr := range st.trees {
		if tr.sessionID == id {
			srv.dropTree(st, treeID)
		}
	}
	delete(st.sessions, id)
}

func (srv *server) dropTree(st *connState, id uint32) {
	for fid, f := range st.handles {
		if f.treeID == id {
			delete(st.handles, fid)
			srv.mu.Lock()
			if f.durable {
				f.disconnected = true
				f.writer = nil
				f.disconnectUntil = time.Now().Add(f.durableTimeout)
			} else {
				delete(srv.opens, fid)
			}
			srv.mu.Unlock()
		}
	}
	delete(st.trees, id)
}

// credentialHash looks up an account's NT hash (case-insensitive
// username). configured reports whether any credentials exist at all.
func (srv *server) credentialHash(user string) (hash [16]byte, found, configured bool) {
	configured = len(srv.opts.Passwords) > 0 || len(srv.opts.NTHashes) > 0
	for name, h := range srv.opts.NTHashes {
		if strings.EqualFold(name, user) && len(h) == 16 {
			copy(hash[:], h)
			return hash, true, configured
		}
	}
	for name, pw := range srv.opts.Passwords {
		if strings.EqualFold(name, user) {
			return NTHash(pw), true, configured
		}
	}
	return hash, false, configured
}

// sessionSetup runs the two-step NTLMSSP exchange: type 1 (or an empty
// / mechTypes-only SPNEGO buffer) gets a type 2 challenge with
// STATUS_MORE_PROCESSING_REQUIRED; type 3 completes the session. The
// security buffer may be raw NTLMSSP or SPNEGO-wrapped; replies mirror
// the wrapping. With credentials configured the type 3 NTLMv2 response
// is verified (wrong password -> STATUS_LOGON_FAILURE); without, any
// claimed user is accepted (see package doc).
func (srv *server) sessionSetup(st *connState, hdr Header, body []byte, resp *Header) (uint32, []byte) {
	req, err := ParseSessionSetupRequest(body)
	if err != nil {
		return StatusInvalidParam, nil
	}
	spnego := false
	var token *NTLMMessage
	if len(req.SecurityBuffer) > 0 {
		// Kerberos AP-REQ, raw / GSS-wrapped / SPNEGO mechToken.
		if apReq, ok := UnwrapKerberosToken(req.SecurityBuffer); ok {
			if _, err := ParseSPNEGO(req.SecurityBuffer); err == nil {
				spnego = true
			}
			return srv.sessionSetupKerberos(st, hdr, resp, apReq, spnego)
		}
		if tok, err := ParseSPNEGO(req.SecurityBuffer); err == nil {
			spnego = true
			if len(tok.MechToken) > 0 {
				if FindNTLMSSP(tok.MechToken) < 0 {
					return StatusLogonFailure, nil
				}
				token, err = ParseNTLMSSP(tok.MechToken)
				if err != nil {
					return StatusInvalidParam, nil
				}
			}
		} else if extracted, ok := ExtractNTLMSSP(req.SecurityBuffer); ok {
			token, err = ParseNTLMSSP(extracted)
			if err != nil {
				return StatusInvalidParam, nil
			}
		}
	}
	wrap := func(status uint32, flags uint16, tokenBytes []byte) (uint32, []byte) {
		if spnego {
			state := SPNEGOAcceptIncomplete
			if status == StatusSuccess {
				state = SPNEGOAcceptCompleted
			}
			wrapped, err := BuildSPNEGONegTokenResp(state, OIDNTLMSSP, tokenBytes)
			if err == nil {
				return status, EncodeSessionSetupResponse(flags, wrapped)
			}
		}
		return status, EncodeSessionSetupResponse(flags, tokenBytes)
	}
	if token == nil || token.Type == NTLMNegotiate {
		sess := st.sessions[hdr.SessionID]
		if sess == nil || sess.done {
			srv.mu.Lock()
			srv.nextSession++
			id := srv.nextSession
			srv.mu.Unlock()
			sess = &session{id: id}
			if _, err := rand.Read(sess.challenge[:]); err != nil {
				// crypto/rand failure is effectively unreachable. In
				// verified mode a zero challenge would weaken replay
				// protection; fail closed instead of issuing it.
				if _, _, configured := srv.credentialHash(""); configured {
					return StatusLogonFailure, nil
				}
				sess.challenge = [8]byte{}
			}
			st.sessions[id] = sess
		}
		if token != nil {
			sess.negotiateRaw = token.Raw
		}
		resp.SessionID = sess.id
		challenge := BuildNTLMChallenge(sess.challenge, srv.opts.TargetName)
		sess.challengeRaw = challenge
		return wrap(StatusMoreProcessingRequired, 0, challenge)
	}
	if token.Type != NTLMAuthenticate {
		return StatusInvalidParam, nil
	}
	sess, ok := st.sessions[hdr.SessionID]
	if !ok {
		return StatusUserSessionDeleted, nil
	}
	if len(srv.opts.AllowedUsers) > 0 {
		allowed := false
		for _, u := range srv.opts.AllowedUsers {
			if strings.EqualFold(u, token.User) {
				allowed = true
				break
			}
		}
		if !allowed {
			return StatusLogonFailure, nil
		}
	}
	if hash, found, configured := srv.credentialHash(token.User); configured {
		domain := token.Domain
		if srv.opts.Domain != "" {
			if !strings.EqualFold(token.Domain, srv.opts.Domain) {
				return StatusLogonFailure, nil
			}
			domain = srv.opts.Domain
		}
		if !found || token.User == "" {
			return StatusLogonFailure, nil
		}
		sessionBaseKey, err := VerifyNTLMv2(hash, token.User, domain, sess.challenge, token.NTResponse)
		if err != nil {
			// Wrong password/hash, stale challenge, or non-v2
			// response: indistinguishable by design.
			return StatusLogonFailure, nil
		}
		sess.signingKey = ExportedSessionKey(sessionBaseKey, token.EncryptedSessionKey)
		sess.authenticated = true
		if srv.opts.RequireEPA &&
			!CheckNTLMChannelBinding(token, srv.opts.ChannelBindingsHash) {
			return StatusLogonFailure, nil
		}
		if srv.opts.RequireMIC {
			if len(token.MIC) != 16 || sess.negotiateRaw == nil ||
				!VerifyNTLMMIC(sess.signingKey, sess.negotiateRaw,
					sess.challengeRaw, token.Raw) {
				return StatusLogonFailure, nil
			}
		}
	} else if srv.opts.RequireEPA || srv.opts.RequireMIC {
		// EPA/MIC cannot be checked without verified credentials;
		// fail closed rather than silently not enforcing them.
		return StatusLogonFailure, nil
	}
	sess.user, sess.domain = token.User, token.Domain
	sess.guest = token.User == ""
	sess.done = true
	resp.SessionID = sess.id
	_ = srv.notify("session.setup", "", sess.user, nil)
	flags := uint16(0)
	if sess.guest {
		flags = SessionFlagGuest | SessionFlagNull
	}
	return wrap(StatusSuccess, flags, nil)
}

// sessionSetupKerberos completes SESSION_SETUP from a Kerberos
// AP-REQ (kerberos.go). Requires Options.KerberosServiceKey; the
// reply carries an AP-REP (mutual authentication) SPNEGO-wrapped
// when the request was.
func (srv *server) sessionSetupKerberos(st *connState, hdr Header, resp *Header, apReq []byte, spnego bool) (uint32, []byte) {
	if len(srv.opts.KerberosServiceKey) == 0 {
		return StatusLogonFailure, nil
	}
	verifyOpts := VerifyAPReqOptions{
		ExpectedPrincipal: srv.opts.KerberosPrincipal,
		ReplayCache:       srv.replay,
	}
	if srv.opts.RequireEPA {
		verifyOpts.ChannelBindingsHash = srv.opts.ChannelBindingsHash
	}
	result, err := VerifyAPReq(srv.opts.KerberosServiceKey, apReq, verifyOpts)
	if err != nil {
		return StatusLogonFailure, nil
	}
	user := ""
	if len(result.Principal.Components) > 0 {
		user = result.Principal.Components[0]
	}
	if len(srv.opts.AllowedUsers) > 0 {
		allowed := false
		for _, u := range srv.opts.AllowedUsers {
			if strings.EqualFold(u, user) {
				allowed = true
				break
			}
		}
		if !allowed {
			return StatusLogonFailure, nil
		}
	}
	srv.mu.Lock()
	srv.nextSession++
	id := srv.nextSession
	srv.mu.Unlock()
	sess := &session{id: id, user: user, domain: result.Principal.Realm,
		done: true, authenticated: true}
	// Signing key: authenticator subkey if present, else the ticket
	// session key (MS-SMB2 session key derivation subset).
	if len(result.Subkey) > 0 {
		sess.signingKey = result.Subkey
	} else {
		sess.signingKey = result.SessionKey
	}
	st.sessions[id] = sess
	resp.SessionID = id
	_ = srv.notify("session.setup", "", sess.user, nil)
	// AP-REP echoing authenticator ctime/cusec, encrypted under the
	// session key (or subkey when the client supplied one).
	apRepKey := result.SessionKey
	if len(result.Subkey) > 0 {
		apRepKey = result.Subkey
	}
	etype := srv.opts.KerberosEType
	if etype == 0 {
		if len(srv.opts.KerberosServiceKey) == 16 {
			etype = ETypeAES128CTSHMACSHA196
		} else {
			etype = ETypeAES256CTSHMACSHA196
		}
	}
	apRep, err := BuildAPRep(apRepKey, etype, &EncAPRepPart{
		CTime: result.Authenticator.CTime, Cusec: result.Authenticator.Cusec})
	if err != nil {
		return StatusSuccess, EncodeSessionSetupResponse(0, nil)
	}
	if spnego {
		wrapped, err := WrapKerberosToken(apRep)
		if err == nil {
			if respToken, err := BuildSPNEGONegTokenResp(
				SPNEGOAcceptCompleted, OIDKerberos5, wrapped); err == nil {
				return StatusSuccess, EncodeSessionSetupResponse(0, respToken)
			}
		}
	}
	return StatusSuccess, EncodeSessionSetupResponse(0, apRep)
}

func (srv *server) treeConnect(st *connState, hdr Header, body []byte, resp *Header) (uint32, []byte) {
	sess, ok := st.sessions[hdr.SessionID]
	if !ok || !sess.done {
		return StatusUserSessionDeleted, nil
	}
	req, err := ParseTreeConnectRequest(body)
	if err != nil {
		return StatusInvalidParam, nil
	}
	if !strings.EqualFold(ShareNameFromPath(req.Path), srv.opts.ShareName) {
		return StatusBadNetworkName, nil
	}
	granted, allowed := evaluateShareACL(srv.opts.ShareACL,
		srv.opts.UserGroups, sess.user)
	if !allowed {
		return StatusAccessDenied, nil
	}
	srv.mu.Lock()
	srv.nextTree++
	id := srv.nextTree
	srv.mu.Unlock()
	st.trees[id] = &tree{id: id, sessionID: sess.id, access: granted}
	resp.TreeID = id
	_ = srv.notify("tree.connect", req.Path, sess.user, nil)
	return StatusSuccess, EncodeTreeConnectResponseAccess(maximalAccessFor(granted))
}

func (srv *server) fileOp(st *connState, hdr Header, body []byte) (uint32, []byte) {
	sess, ok := st.sessions[hdr.SessionID]
	if !ok || !sess.done {
		return StatusUserSessionDeleted, nil
	}
	if _, ok := st.trees[hdr.TreeID]; !ok {
		return StatusInvalidHandle, nil
	}
	switch hdr.Command {
	case CmdCreate:
		// Oplock/lease break acknowledgments also arrive as CREATE
		// with structure size 24 / 36 (oplock.go).
		if level, fid, ok := parseOplockBreakAck(body); ok {
			srv.mu.Lock()
			if f, exists := srv.opens[fid]; exists && f.sessionID == sess.id {
				f.oplockLevel = level
			}
			srv.mu.Unlock()
			return StatusSuccess, EncodeOplockBreakNotification(level, fid)
		}
		if key, state, ok := parseLeaseBreakAck(body); ok {
			srv.mu.Lock()
			for _, f := range srv.opens {
				if f.sessionID == sess.id && f.hasLease && f.leaseKey == key {
					f.leaseState = state
				}
			}
			srv.mu.Unlock()
			return StatusSuccess, EncodeLeaseBreakNotification(key, state, state)
		}
		return srv.create(st, hdr, body, sess)
	case CmdRead:
		return srv.read(st, hdr, body)
	case CmdWrite:
		return srv.write(st, hdr, body, sess)
	case CmdClose:
		return srv.closeFile(st, hdr, body)
	}
	return StatusNotSupported, nil
}

func (srv *server) create(st *connState, hdr Header, body []byte, sess *session) (uint32, []byte) {
	req, err := ParseCreateRequest(body)
	if err != nil {
		return StatusInvalidParam, nil
	}
	p := normalizeSharePath(req.Name)
	// Share ACL (acl.go): desired access + mutating dispositions.
	treeAccess := uint32(ShareAccessFull)
	if tr, ok := st.trees[hdr.TreeID]; ok {
		treeAccess = tr.access
	}
	if len(srv.opts.ShareACL) > 0 {
		if !desiredAccessAllowed(treeAccess, req.DesiredAccess) {
			return StatusAccessDenied, nil
		}
		mutatingDisp := req.CreateDisposition != CreateOpen ||
			req.CreateOptions&CreateOptDeleteOnClose != 0
		if mutatingDisp && p != "" && treeAccess&ShareAccessWrite == 0 {
			return StatusAccessDenied, nil
		}
		if !mutatingDisp && treeAccess&ShareAccessRead == 0 &&
			treeAccess&ShareAccessWrite == 0 {
			return StatusAccessDenied, nil
		}
	}
	// Durable reconnect (DHNC by FileId, or DH2C by CreateGuid
	// matching a disconnected durable open of the same user/path).
	if req.ReconnectFileID != 0 || (req.HasCreateGUID && req.DurableRequest) {
		if status, respBody, handled := srv.durableReconnect(st, hdr, sess, req, p); handled {
			return status, respBody
		}
	}
	wantDir := req.CreateOptions&CreateOptDirectoryFile != 0
	wantFile := req.CreateOptions&CreateOptNonDirectoryFile != 0
	mutating := req.CreateDisposition != CreateOpen ||
		req.CreateOptions&CreateOptDeleteOnClose != 0
	if srv.opts.ReadOnly && mutating && p != "" {
		// Opening the root / existing objects read-only stays allowed;
		// dispositions that create or truncate do not. (OPEN_IF on an
		// existing file is rejected too — conservative, documented.)
		if req.CreateDisposition != CreateOpenIf {
			return StatusAccessDenied, nil
		}
	}
	if err := srv.notify("file.create", p, sess.user, nil); err != nil {
		return StatusAccessDenied, nil
	}
	sh := srv.share
	sh.mu.Lock()
	defer sh.mu.Unlock()
	_, isFile := sh.files[p]
	isDir := sh.dirs[p]
	exists := isFile || isDir
	if p == "" {
		exists, isDir, isFile = true, true, false
	}
	action := uint32(ActionOpened)
	now := time.Now()
	switch req.CreateDisposition {
	case CreateOpen:
		if !exists {
			if !sh.parentExistsLocked(p) {
				return StatusObjectPathNotFound, nil
			}
			return StatusObjectNameNotFound, nil
		}
	case CreateCreate:
		if exists {
			return StatusObjectNameCollision, nil
		}
		if !sh.parentExistsLocked(p) {
			return StatusObjectPathNotFound, nil
		}
		action = ActionCreated
	case CreateOpenIf:
		if !exists {
			if !sh.parentExistsLocked(p) {
				return StatusObjectPathNotFound, nil
			}
			action = ActionCreated
		}
	case CreateOverwrite:
		if !exists {
			return StatusObjectNameNotFound, nil
		}
		action = ActionOverwritten
	case CreateOverwriteIf, CreateSupersede:
		if exists {
			action = ActionOverwritten
			if req.CreateDisposition == CreateSupersede {
				action = ActionSuperseded
			}
		} else {
			if !sh.parentExistsLocked(p) {
				return StatusObjectPathNotFound, nil
			}
			action = ActionCreated
		}
	default:
		return StatusInvalidParam, nil
	}
	if exists && wantDir && isFile {
		return StatusNotADirectory, nil
	}
	if exists && wantFile && isDir {
		return StatusFileIsADirectory, nil
	}
	if srv.opts.ReadOnly && action != ActionOpened {
		return StatusAccessDenied, nil
	}
	if !exists {
		if wantDir {
			sh.dirs[p] = true
			isDir = true
		} else {
			sh.files[p] = nil
			isFile = true
		}
		sh.mtime[p] = now
	} else if action == ActionOverwritten || action == ActionSuperseded {
		if isDir {
			return StatusFileIsADirectory, nil
		}
		sh.files[p] = nil
		sh.mtime[p] = now
	}
	srv.mu.Lock()
	srv.nextFile++
	fid := srv.nextFile
	srv.mu.Unlock()
	of := &openFile{id: fid, treeID: hdr.TreeID, sessionID: sess.id,
		path: p, isDir: isDir, user: sess.user,
		deleteOnClose: req.CreateOptions&CreateOptDeleteOnClose != 0,
		writer:        st.writer}
	var extraCtx []createContext
	if req.DurableRequest && !isDir {
		of.durable = true
		of.durableTimeout = capDurableTimeout(req.DurableTimeout)
		if req.HasCreateGUID {
			of.durableGUID = req.CreateGUID
			of.hasDurableGUID = true
		}
		extraCtx = append(extraCtx, durableResponseContext(
			req.DurableVersion, uint32(of.durableTimeout/time.Millisecond)))
	}
	st.handles[fid] = of
	oplockLevel, lease := srv.grantOplock(of, req)
	var size int64
	if isFile {
		size = int64(len(sh.files[p]))
	}
	mtime := sh.mtime[p]
	if mtime.IsZero() {
		mtime = now
	}
	return StatusSuccess, encodeCreateResponseContexts(action, isDir, size, mtime, fid, oplockLevel, lease, extraCtx)
}

func (srv *server) lookupHandle(st *connState, hdrTreeID uint32, fid uint64) (*openFile, bool) {
	f, ok := st.handles[fid]
	return f, ok && f.treeID == hdrTreeID
}

func (srv *server) read(st *connState, hdr Header, body []byte) (uint32, []byte) {
	req, err := ParseReadRequest(body)
	if err != nil {
		return StatusInvalidParam, nil
	}
	f, ok := srv.lookupHandle(st, hdr.TreeID, req.FileID)
	if !ok {
		return StatusInvalidHandle, nil
	}
	if f.isDir {
		return StatusInvalidParam, nil
	}
	if len(srv.opts.ShareACL) > 0 {
		if tr, ok := st.trees[hdr.TreeID]; ok &&
			tr.access&ShareAccessRead == 0 && tr.access&ShareAccessWrite == 0 {
			return StatusAccessDenied, nil
		}
	}
	sh := srv.share
	sh.mu.Lock()
	content, exists := sh.files[f.path]
	var data []byte
	if exists && req.Offset < uint64(len(content)) {
		end := req.Offset + uint64(req.Length)
		if end > uint64(len(content)) {
			end = uint64(len(content))
		}
		data = append([]byte(nil), content[req.Offset:end]...)
	}
	sh.mu.Unlock()
	if !exists {
		return StatusObjectNameNotFound, nil
	}
	if len(data) == 0 && req.Length > 0 {
		return StatusEndOfFile, nil
	}
	return StatusSuccess, EncodeReadResponse(data)
}

func (srv *server) write(st *connState, hdr Header, body []byte, sess *session) (uint32, []byte) {
	req, err := ParseWriteRequest(body)
	if err != nil {
		return StatusInvalidParam, nil
	}
	f, ok := srv.lookupHandle(st, hdr.TreeID, req.FileID)
	if !ok {
		return StatusInvalidHandle, nil
	}
	if f.isDir {
		return StatusInvalidParam, nil
	}
	if srv.opts.ReadOnly {
		return StatusAccessDenied, nil
	}
	if len(srv.opts.ShareACL) > 0 {
		if tr, ok := st.trees[hdr.TreeID]; ok &&
			tr.access&ShareAccessWrite == 0 {
			return StatusAccessDenied, nil
		}
	}
	if err := srv.notify("file.write", f.path, sess.user, req.Data); err != nil {
		return StatusAccessDenied, nil
	}
	sh := srv.share
	sh.mu.Lock()
	content, exists := sh.files[f.path]
	if exists {
		end := req.Offset + uint64(len(req.Data))
		if end > uint64(len(content)) {
			grown := make([]byte, end)
			copy(grown, content)
			content = grown
		}
		copy(content[req.Offset:], req.Data)
		sh.files[f.path] = content
		sh.mtime[f.path] = time.Now()
	}
	sh.mu.Unlock()
	if !exists {
		return StatusObjectNameNotFound, nil
	}
	return StatusSuccess, EncodeWriteResponse(uint32(len(req.Data)))
}

func (srv *server) closeFile(st *connState, hdr Header, body []byte) (uint32, []byte) {
	req, err := ParseCloseRequest(body)
	if err != nil {
		return StatusInvalidParam, nil
	}
	f, ok := srv.lookupHandle(st, hdr.TreeID, req.FileID)
	if !ok {
		return StatusInvalidHandle, nil
	}
	delete(st.handles, req.FileID)
	srv.mu.Lock()
	delete(srv.opens, req.FileID)
	srv.mu.Unlock()
	sh := srv.share
	sh.mu.Lock()
	defer sh.mu.Unlock()
	var size int64
	if content, exists := sh.files[f.path]; exists {
		size = int64(len(content))
	}
	mtime := sh.mtime[f.path]
	if f.deleteOnClose && !srv.opts.ReadOnly && f.path != "" {
		if f.isDir {
			// Only delete empty directories.
			empty := true
			prefix := f.path + "/"
			for p := range sh.files {
				if strings.HasPrefix(p, prefix) {
					empty = false
				}
			}
			for p := range sh.dirs {
				if p != f.path && strings.HasPrefix(p, prefix) {
					empty = false
				}
			}
			if empty {
				delete(sh.dirs, f.path)
				delete(sh.mtime, f.path)
			}
		} else {
			delete(sh.files, f.path)
			delete(sh.mtime, f.path)
		}
	}
	if mtime.IsZero() {
		mtime = time.Now()
	}
	return StatusSuccess, EncodeCloseResponse(f.isDir, size, mtime)
}

// grantOplock registers the open handle, breaks conflicting holders
// on other sessions (notification sent asynchronously; the holder is
// downgraded immediately — see oplock.go limits), and computes the
// granted oplock level / lease for this CREATE.
func (srv *server) grantOplock(of *openFile, req *CreateRequest) (byte, *LeaseGrant) {
	if of.isDir && !req.HasLease {
		srv.mu.Lock()
		if srv.opens == nil {
			srv.opens = map[uint64]*openFile{}
		}
		srv.opens[of.id] = of
		srv.mu.Unlock()
		return OplockNone, nil
	}
	type notice struct {
		writer func([]byte) error
		msg    []byte
	}
	var notices []notice
	conflict := false
	srv.mu.Lock()
	if srv.opens == nil {
		srv.opens = map[uint64]*openFile{}
	}
	for _, other := range srv.opens {
		if other.path != of.path || other.sessionID == of.sessionID {
			continue
		}
		conflict = true
		if other.oplockLevel == OplockExclusive || other.oplockLevel == OplockBatch {
			other.oplockLevel = OplockLevelII
			hdr := Header{Command: CmdCreate, Flags: FlagServerToRedir,
				MessageID: 0xFFFFFFFFFFFFFFFF, SessionID: other.sessionID,
				TreeID: other.treeID}
			notices = append(notices, notice{other.writer,
				append(hdr.EncodeHeader(), EncodeOplockBreakNotification(OplockLevelII, other.id)...)})
		}
		if other.hasLease && other.leaseState&LeaseWrite != 0 {
			current := other.leaseState
			other.leaseState &^= LeaseWrite
			other.leaseEpoch++ // lease v2 epoch increments per break
			hdr := Header{Command: CmdCreate, Flags: FlagServerToRedir,
				MessageID: 0xFFFFFFFFFFFFFFFF, SessionID: other.sessionID,
				TreeID: other.treeID}
			notices = append(notices, notice{other.writer,
				append(hdr.EncodeHeader(), EncodeLeaseBreakNotificationEpoch(other.leaseKey, other.leaseEpoch, current, other.leaseState)...)})
		}
	}
	var lease *LeaseGrant
	var level byte = OplockNone
	if req.HasLease {
		state := req.LeaseState & (LeaseRead | LeaseHandle | LeaseWrite)
		if conflict {
			state &^= LeaseWrite
		}
		if of.isDir {
			state &^= LeaseWrite // directory leases are R/H only
		}
		of.hasLease, of.leaseKey, of.leaseState = true, req.LeaseKey, state
		of.leaseVersion = req.LeaseVersion
		of.leaseEpoch = req.LeaseEpoch
		if of.leaseEpoch == 0 {
			of.leaseEpoch = 1
		}
		of.leaseParentKey = req.LeaseParentKey
		lease = &LeaseGrant{Key: req.LeaseKey, State: state,
			Version: req.LeaseVersion, Epoch: of.leaseEpoch,
			ParentKey: req.LeaseParentKey, Flags: req.LeaseFlags}
		level = OplockLease
	} else {
		switch req.RequestedOplockLevel {
		case OplockLevelII, OplockExclusive, OplockBatch:
			level = req.RequestedOplockLevel
		}
		if conflict && (level == OplockExclusive || level == OplockBatch) {
			level = OplockLevelII
		}
		of.oplockLevel = level
	}
	srv.opens[of.id] = of
	srv.mu.Unlock()
	for _, n := range notices {
		if n.writer != nil {
			go func(n notice) { _ = n.writer(n.msg) }(n)
		}
	}
	return level, lease
}

// errorBody is the SMB2 ERROR response fixed part (structure size 9).
func errorBody() []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint16(b[0:2], 9)
	return b
}

// durableReconnect handles DHNC / DH2C reclaim of a disconnected
// durable open. handled=false means "no matching disconnected
// durable open; proceed as a fresh CREATE" (only for DH2C, which is
// also the fresh-request form). DHNC with no match is an error.
func (srv *server) durableReconnect(st *connState, hdr Header, sess *session, req *CreateRequest, p string) (uint32, []byte, bool) {
	// Lock order note: srv.mu is released before taking share.mu
	// (create() takes share.mu then srv.mu; inverting would deadlock).
	srv.mu.Lock()
	now := time.Now()
	var match *openFile
	for _, f := range srv.opens {
		if !f.durable {
			continue
		}
		if req.ReconnectFileID != 0 && f.id == req.ReconnectFileID {
			match = f
			break
		}
		if req.HasCreateGUID && f.hasDurableGUID && f.durableGUID == req.CreateGUID {
			match = f
			break
		}
	}
	if match == nil {
		if req.ReconnectFileID != 0 {
			srv.mu.Unlock()
			return StatusObjectNameNotFound, nil, true
		}
		srv.mu.Unlock()
		return 0, nil, false
	}
	if !match.disconnected {
		// Still connected on another session: cannot reclaim.
		srv.mu.Unlock()
		return StatusAccessDenied, nil, true
	}
	if now.After(match.disconnectUntil) {
		delete(srv.opens, match.id)
		if req.ReconnectFileID != 0 {
			srv.mu.Unlock()
			return StatusObjectNameNotFound, nil, true
		}
		srv.mu.Unlock()
		return 0, nil, false
	}
	if !strings.EqualFold(match.user, sess.user) || match.path != p {
		srv.mu.Unlock()
		return StatusAccessDenied, nil, true
	}
	// Reclaim: reattach to this connection/session/tree.
	match.disconnected = false
	match.sessionID = sess.id
	match.treeID = hdr.TreeID
	match.writer = st.writer
	st.handles[match.id] = match
	version := req.DurableVersion
	if version == 0 {
		version = 1
	}
	extraCtx := []createContext{durableResponseContext(version,
		uint32(match.durableTimeout/time.Millisecond))}
	var lease *LeaseGrant
	level := match.oplockLevel
	if match.hasLease {
		lease = &LeaseGrant{Key: match.leaseKey, State: match.leaseState,
			Version: match.leaseVersion, Epoch: match.leaseEpoch,
			ParentKey: match.leaseParentKey}
		level = OplockLease
	}
	matchID, matchIsDir := match.id, match.isDir
	srv.mu.Unlock()
	sh := srv.share
	sh.mu.Lock()
	size := int64(len(sh.files[match.path]))
	mtime := sh.mtime[match.path]
	sh.mu.Unlock()
	if mtime.IsZero() {
		mtime = now
	}
	return StatusSuccess, encodeCreateResponseContexts(ActionOpened,
		matchIsDir, size, mtime, matchID, level, lease, extraCtx), true
}
